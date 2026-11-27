// Copyright 2024 ETH Zurich
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//   http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#include "scion/scion.h"

#include "control_plane/topology.hpp"

#include <arpa/inet.h>
#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <new>
#include <string>
#include <sys/socket.h>
#include <utility>
#include <vector>

#define JSMN_STATIC
// The tokenizer is third-party C code
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wconversion"
#pragma GCC diagnostic ignored "-Wsign-conversion"
#pragma GCC diagnostic ignored "-Wold-style-cast"
#pragma GCC diagnostic ignored "-Wunused-function"
#include "util/jsmn.h"
#pragma GCC diagnostic pop

#include "common/isd_as.hpp"

namespace scion {

namespace {

// Same limit as csnet: topology files with more tokens are rejected.
constexpr unsigned int kMaxTokens = 1024;

// Sets the port and length of an address (the BSD sockaddr structures have a length field, lwIP too).
#if defined(__APPLE__) || defined(ESP_PLATFORM)
#define SCION_SOCKADDR_HAS_LEN 1
#endif

// The tokens of a parsed JSON document, with the bound checks that csnet's C code does not have.
struct Tokens {
	const char *json;
	const jsmntok_t *tok;
	int count;

	// Whether idx is a token of the document.
	bool valid(int idx) const
	{
		return idx >= 0 && idx < count;
	}

	// Whether the token is the string s.
	bool equals(int idx, const char *s) const
	{
		if (!valid(idx)) {
			return false;
		}
		const size_t len = std::strlen(s);
		return tok[idx].type == JSMN_STRING && static_cast<size_t>(tok[idx].end - tok[idx].start) == len
			   && std::strncmp(json + tok[idx].start, s, len) == 0;
	}

	// Skips a token including its children, returns the index of the next token.
	int skip(int idx) const
	{
		int j = idx + 1;
		if (!valid(idx)) {
			return count;
		}
		if (tok[idx].type == JSMN_OBJECT) {
			for (int n = 0; n < tok[idx].size * 2; n++) {
				j = skip(j);
			}
		} else if (tok[idx].type == JSMN_ARRAY) {
			for (int n = 0; n < tok[idx].size; n++) {
				j = skip(j);
			}
		}
		return j;
	}

	// Finds the value token for a key inside an object, or -1 if there is none.
	int find(int obj, const char *key) const
	{
		if (!valid(obj) || tok[obj].type != JSMN_OBJECT) {
			return -1;
		}

		int i = obj + 1;
		for (int n = 0; n < tok[obj].size; n++) {
			const int k = i;
			const int v = i + 1;
			if (!valid(v)) {
				return -1;
			}
			if (equals(k, key)) {
				return v;
			}
			i = skip(v);
		}
		return -1;
	}

	// The text of a token, truncated to cap - 1 characters like the fixed buffers of csnet. Empty for no token.
	std::string str(int idx, size_t cap) const
	{
		if (!valid(idx)) {
			return {};
		}
		size_t len = static_cast<size_t>(tok[idx].end - tok[idx].start);
		if (len >= cap) {
			len = cap - 1;
		}
		std::string s(json + tok[idx].start, len);
		// csnet copies into a C string, so the text ends at the first NUL
		s.resize(std::strlen(s.c_str()));
		return s;
	}

	// Whether the array token contains the string wanted.
	bool array_contains(int arr_idx, const char *wanted) const
	{
		if (!valid(arr_idx) || tok[arr_idx].type != JSMN_ARRAY) {
			return false;
		}
		int i = arr_idx + 1;
		for (int n = 0; n < tok[arr_idx].size; n++) {
			if (equals(i, wanted)) {
				return true;
			}
			i = skip(i);
		}
		return false;
	}
};

// Parses "ip:port" or "[ip6]:port".
Error parse_address(const std::string &buff, sockaddr_storage *addr, socklen_t *addr_len)
{
	// Find last colon
	const size_t colon = buff.rfind(':');
	if (colon == std::string::npos) {
		return SCION_ERR_TOPOLOGY_INVALID;
	}

	size_t ip_len = colon;
	std::uint16_t *port_storage;
	if (buff.find('[') < ip_len && buff.find(']') < ip_len) {
		// IPv6, which was "[IP]:Port", do not copy "[" and "]"
		ip_len -= 2;
		const std::string ip = buff.substr(1, ip_len);

		auto *addr_in6 = reinterpret_cast<sockaddr_in6 *>(addr);
		addr_in6->sin6_family = AF_INET6;
#ifdef SCION_SOCKADDR_HAS_LEN
		addr_in6->sin6_len = sizeof(*addr_in6);
#endif
		*addr_len = sizeof(*addr_in6);
		if (inet_pton(AF_INET6, ip.c_str(), &addr_in6->sin6_addr) != 1) {
			return SCION_ERR_TOPOLOGY_INVALID;
		}
		port_storage = &addr_in6->sin6_port;
	} else {
		const std::string ip = buff.substr(0, ip_len);

		auto *addr_in = reinterpret_cast<sockaddr_in *>(addr);
		addr_in->sin_family = AF_INET;
#ifdef SCION_SOCKADDR_HAS_LEN
		addr_in->sin_len = sizeof(*addr_in);
#endif
		*addr_len = sizeof(*addr_in);
		if (inet_pton(AF_INET, ip.c_str(), &addr_in->sin_addr) != 1) {
			return SCION_ERR_TOPOLOGY_INVALID;
		}
		port_storage = &addr_in->sin_port;
	}

	// Port
	const std::string port = buff.substr(colon + 1);
	if (port.empty()) {
		return SCION_ERR_TOPOLOGY_INVALID;
	}
	*port_storage = htons(static_cast<std::uint16_t>(std::strtoul(port.c_str(), nullptr, 10)));

	return kOk;
}

Error parse_interfaces(const Tokens &t, int interfaces_idx, BorderRouter &br)
{
	if (!t.valid(interfaces_idx)) {
		return SCION_ERR_TOPOLOGY_INVALID;
	}

	int i = interfaces_idx + 1;
	for (int n = 0; n < t.tok[interfaces_idx].size; n++) {
		if (!t.valid(i + 1)) {
			return SCION_ERR_TOPOLOGY_INVALID;
		}
		// The key of every entry is the interface number of the current border router
		const std::string ifid = t.str(i, 32);
		br.ifids.push_back(static_cast<scion_ifid>(std::strtoul(ifid.c_str(), nullptr, 10)));

		i = t.skip(i + 1);
	}
	return kOk;
}

Error parse_control_service(const Tokens &t, int cs_idx, Topology &topo)
{
	if (!t.valid(cs_idx) || t.tok[cs_idx].type != JSMN_OBJECT) {
		return SCION_ERR_TOPOLOGY_INVALID;
	}

	if (t.tok[cs_idx].size > 0) {
		// The first key is the name of the control service instance
		const int obj = cs_idx + 2;

		// extract and parse control service address
		const std::string addr = t.str(t.find(obj, "addr"), 64);
		if (parse_address(addr, &topo.cs_addr, &topo.cs_addr_len) != 0) {
			return SCION_ERR_TOPOLOGY_INVALID;
		}
		// The JSON structure would allow multiple control services, but currently only 1 is supported.
		return kOk;
	}
	return SCION_ERR_TOPOLOGY_INVALID;
}

Error parse_border_routers(const Tokens &t, int br_idx, Topology &topo)
{
	if (!t.valid(br_idx)) {
		return SCION_ERR_TOPOLOGY_INVALID;
	}

	int i = br_idx + 1;
	for (int n = 0; n < t.tok[br_idx].size; n++) {
		// i is the border router instance name
		const int obj = i + 1;

		BorderRouter br;
		// extract and parse internal border router address
		const std::string internal = t.str(t.find(obj, "internal_addr"), 64);
		if (parse_address(internal, &br.addr, &br.addr_len) != 0) {
			return SCION_ERR_TOPOLOGY_INVALID;
		}

		if (parse_interfaces(t, t.find(obj, "interfaces"), br) < 0) {
			return SCION_ERR_TOPOLOGY_INVALID;
		}

		topo.border_routers.push_back(std::move(br));
		i = t.skip(obj);
	}
	return kOk;
}

} // namespace

Result<Topology> topology_from_json(std::string_view json_text)
{
	// csnet parses a C string: the text ends at the first NUL
	const std::string json(json_text.substr(0, json_text.find('\0')));

	jsmn_parser parser;
	std::vector<jsmntok_t> tok(kMaxTokens);

	jsmn_init(&parser);
	const int r = jsmn_parse(&parser, json.c_str(), json.size(), tok.data(), kMaxTokens);
	if (r < 1 || tok[0].type != JSMN_OBJECT) {
		return fail(SCION_ERR_TOPOLOGY_INVALID);
	}

	const Tokens t{ json.c_str(), tok.data(), r };
	Topology topo;

	// Try extracting the core attribute
	topo.local_core = t.array_contains(t.find(0, "attributes"), "core");

	// Extract and parse the ISD-AS
	const std::string isd_as = t.str(t.find(0, "isd_as"), 16);
	auto ia = ia_parse(isd_as);
	if (!ia) {
		return fail(SCION_ERR_TOPOLOGY_INVALID);
	}
	topo.ia = *ia;

	// Extract and parse the control service
	Error err = parse_control_service(t, t.find(0, "control_service"), topo);
	if (err < 0) {
		return fail(err);
	}
	// Take the address family of the control service as the address family of the topology
	topo.local_addr_family = static_cast<scion_addr_family>(topo.cs_addr.ss_family);

	// Extract and parse the border routers
	err = parse_border_routers(t, t.find(0, "border_routers"), topo);
	if (err < 0) {
		return fail(err);
	}

	return topo;
}

Result<Topology> topology_from_file(const char *path)
{
	FILE *f = std::fopen(path, "r");
	if (f == nullptr) {
		return fail(SCION_ERR_FILE_NOT_FOUND);
	}

	Error err = kOk;
	std::string json;
	if (std::fseek(f, 0L, SEEK_END) != 0) {
		err = SCION_ERR_TOPOLOGY_INVALID;
	} else {
		const long pos = std::ftell(f);
		if (pos < 0) {
			err = SCION_ERR_TOPOLOGY_INVALID;
		} else if (std::fseek(f, 0L, SEEK_SET) != 0) {
			err = SCION_ERR_TOPOLOGY_INVALID;
		} else {
			json.resize(static_cast<size_t>(pos));
			if (std::fread(json.data(), 1, json.size() + 1, f) != json.size()) {
				err = SCION_ERR_TOPOLOGY_INVALID;
			}
		}
	}
	(void)std::fclose(f);
	if (err < 0) {
		return fail(err);
	}

	return topology_from_json(json);
}

Result<Underlay> topology_next_underlay_hop(const Topology &topology, scion_ifid ifid)
{
	for (const BorderRouter &br : topology.border_routers) {
		bool match = ifid == kInterfaceAny;
		for (size_t i = 0; !match && i < br.ifids.size(); i++) {
			match = br.ifids[i] == ifid;
		}
		if (match) {
			Underlay underlay;
			underlay.addr = br.addr;
			underlay.addrlen = br.addr_len;
			underlay.addr_family = static_cast<scion_addr_family>(br.addr.ss_family);
			return underlay;
		}
	}

	return fail(SCION_ERR_TOPOLOGY_INVALID);
}

} // namespace scion

extern "C" {

int scion_topology_from_file(struct scion_topology **topology, const char *path)
{
	assert(topology);

	auto result = scion::topology_from_file(path);
	if (!result) {
		return result.error();
	}

	auto *topo = new (std::nothrow) scion_topology(std::move(*result));
	if (topo == nullptr) {
		return SCION_ERR_MEM_ALLOC_FAIL;
	}
	*topology = topo;
	return 0;
}

scion_ia scion_topology_get_local_ia(const struct scion_topology *topo)
{
	assert(topo != nullptr);

	return topo->ia;
}

void scion_topology_free(struct scion_topology *topo)
{
	delete topo;
}

} // extern "C"
