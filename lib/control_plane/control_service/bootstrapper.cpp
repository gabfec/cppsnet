// Copyright 2025 ETH Zurich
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

#include "scion/scion_topology.h"

#include "control_plane/control_service/bootstrapper.hpp"

#include <arpa/inet.h>
#include <arpa/nameser.h>
#include <cassert>
#include <cinttypes>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <curl/curl.h>
#include <netinet/in.h>
#include <resolv.h>
#include <string>
#include <sys/socket.h>
#include <vector>

#include "util/endian.hpp"

namespace scion {

namespace {

constexpr int kDiscoveryServerDefaultPort = 8041;

constexpr std::size_t kMaxNaptrRecursionDepth = 5;

struct NaptrRecord {
	std::uint16_t order = 0;
	std::uint16_t preference = 0;
	char flag[2] = {};
	char target[NS_MAXDNAME] = {};
};

struct PtrRecord {
	char target[NS_MAXDNAME] = {};
};

struct SrvRecord {
	std::uint16_t priority = 0;
	std::uint16_t weight = 0;
	std::uint16_t port = 0;
	char target[NS_MAXDNAME] = {};
};

struct ARecord {
	std::uint8_t ip[4] = {};
};

struct AaaaRecord {
	std::uint8_t ip[16] = {};
};

// Downloads the topology file from a discovery server into the stream. Returns 0 on success.
int fetch_topology_from_discovery_server(const sockaddr *addr, FILE *topology_stream)
{
	assert(addr->sa_family == AF_INET || addr->sa_family == AF_INET6);

	char url[sizeof("http://[]:65535/topology") + INET6_ADDRSTRLEN];

	if (addr->sa_family == AF_INET) {
		const auto *in_addr = reinterpret_cast<const sockaddr_in *>(addr);

		char ip_addr_str[INET_ADDRSTRLEN];
		if (inet_ntop(AF_INET, &in_addr->sin_addr, ip_addr_str, sizeof(ip_addr_str)) == nullptr) {
			return -1;
		}

		const int print_ret = std::snprintf(
			url, sizeof(url), "http://%s:%" PRIu16 "/topology", ip_addr_str, ntohs(in_addr->sin_port));
		if (print_ret < 0 || static_cast<std::size_t>(print_ret) >= sizeof(url)) {
			return -1;
		}
	} else {
		const auto *in_addr = reinterpret_cast<const sockaddr_in6 *>(addr);

		char ip_addr_str[INET6_ADDRSTRLEN];
		if (inet_ntop(AF_INET6, &in_addr->sin6_addr, ip_addr_str, sizeof(ip_addr_str)) == nullptr) {
			return -1;
		}

		const int print_ret = std::snprintf(
			url, sizeof(url), "http://[%s]:%" PRIu16 "/topology", ip_addr_str, ntohs(in_addr->sin6_port));
		if (print_ret < 0 || static_cast<std::size_t>(print_ret) >= sizeof(url)) {
			return -1;
		}
	}

	if (curl_global_init(CURL_GLOBAL_NOTHING) != CURLE_OK) {
		return -1;
	}

	int ret = 0;
	CURL *curl = curl_easy_init();
	if (curl == nullptr) {
		ret = -1;
	} else {
		curl_easy_setopt(curl, CURLOPT_URL, url);
		rewind(topology_stream);
		curl_easy_setopt(curl, CURLOPT_WRITEDATA, topology_stream);

		if (curl_easy_perform(curl) != CURLE_OK) {
			ret = -1;
		} else {
			long response_code;
			const CURLcode code = curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &response_code);
			if (code != CURLE_OK || response_code != 200) {
				ret = -1;
			}
		}
		curl_easy_cleanup(curl);
	}

	curl_global_cleanup();

	return ret;
}

// Sends a query and parses the header of the answer. Returns a negative number if the query or the parsing fails,
// else the length of the answer.
int query(res_state resolver, const char *name, int type, std::uint8_t *answer, int answer_cap, ns_msg *handle)
{
	int ret = res_nquery(resolver, name, ns_c_in, type, answer, answer_cap);
	if (ret < 0) {
		return ret;
	}

	const int answerlen = ret;
	ret = ns_initparse(answer, answerlen, handle);
	if (ret != 0) {
		return ret;
	}
	return answerlen;
}

int query_a_records(res_state resolver, const char *name, std::vector<ARecord> &records)
{
	std::uint8_t answer[NS_PACKETSZ];
	ns_msg handle;
	if (const int ret = query(resolver, name, ns_t_a, answer, sizeof(answer), &handle); ret < 0) {
		return ret;
	}

	const std::uint16_t msg_count = ns_msg_count(handle, ns_s_an);
	for (std::uint16_t i = 0; i < msg_count; i++) {
		ns_rr rr;
		if (ns_parserr(&handle, ns_s_an, i, &rr) != 0) {
			continue;
		}

		ARecord record;
		std::memcpy(record.ip, ns_rr_rdata(rr), 4);
		records.push_back(record);
	}

	return 0;
}

int query_aaaa_records(res_state resolver, const char *name, std::vector<AaaaRecord> &records)
{
	std::uint8_t answer[NS_PACKETSZ];
	ns_msg handle;
	if (const int ret = query(resolver, name, ns_t_aaaa, answer, sizeof(answer), &handle); ret < 0) {
		return ret;
	}

	const std::uint16_t msg_count = ns_msg_count(handle, ns_s_an);
	for (std::uint16_t i = 0; i < msg_count; i++) {
		ns_rr rr;
		if (ns_parserr(&handle, ns_s_an, i, &rr) != 0) {
			continue;
		}

		AaaaRecord record;
		std::memcpy(record.ip, ns_rr_rdata(rr), 16);
		records.push_back(record);
	}

	return 0;
}

int query_ptr_records(res_state resolver, const char *name, std::vector<PtrRecord> &records)
{
	std::uint8_t answer[NS_PACKETSZ];
	ns_msg handle;
	const int answerlen = query(resolver, name, ns_t_ptr, answer, sizeof(answer), &handle);
	if (answerlen < 0) {
		return answerlen;
	}

	const std::uint16_t msg_count = ns_msg_count(handle, ns_s_an);
	for (std::uint16_t i = 0; i < msg_count; i++) {
		ns_rr rr;
		if (ns_parserr(&handle, ns_s_an, i, &rr) != 0) {
			continue;
		}

		const std::uint8_t *comp_target_name = ns_rr_rdata(rr);

		PtrRecord record;
		if (dn_expand(answer, answer + answerlen, comp_target_name, record.target, sizeof(record.target)) < 0) {
			continue;
		}
		records.push_back(record);
	}

	return 0;
}

int query_srv_records(res_state resolver, const char *name, std::vector<SrvRecord> &records)
{
	std::uint8_t answer[NS_PACKETSZ];
	ns_msg handle;
	const int answerlen = query(resolver, name, ns_t_srv, answer, sizeof(answer), &handle);
	if (answerlen < 0) {
		return answerlen;
	}

	const std::uint16_t msg_count = ns_msg_count(handle, ns_s_an);
	for (std::uint16_t i = 0; i < msg_count; i++) {
		ns_rr rr;
		if (ns_parserr(&handle, ns_s_an, i, &rr) != 0) {
			continue;
		}

		const std::uint8_t *rdata = ns_rr_rdata(rr);

		SrvRecord record;
		if (dn_expand(answer, answer + answerlen, rdata + 6, record.target, sizeof(record.target)) < 0) {
			continue;
		}
		record.priority = load_be16(rdata);
		record.weight = load_be16(rdata + 2);
		record.port = load_be16(rdata + 4);
		records.push_back(record);
	}

	return 0;
}

int query_naptr_records(res_state resolver, const char *name, std::vector<NaptrRecord> &records)
{
	std::uint8_t answer[NS_PACKETSZ];
	ns_msg handle;
	const int answerlen = query(resolver, name, ns_t_naptr, answer, sizeof(answer), &handle);
	if (answerlen < 0) {
		return answerlen;
	}

	const std::uint16_t msg_count = ns_msg_count(handle, ns_s_an);
	for (std::uint16_t i = 0; i < msg_count; i++) {
		ns_rr rr;
		if (ns_parserr(&handle, ns_s_an, i, &rr) != 0) {
			continue;
		}

		const std::uint8_t *rdata = ns_rr_rdata(rr);

		std::size_t flag_len;
		if (rdata[4] == 0) {
			flag_len = 0;
		} else if (rdata[4] == 1 && (rdata[5] == 'A' || rdata[5] == 'S')) {
			flag_len = 1;
		} else {
			// Ignore flags other an 'A', 'S' or empty
			continue;
		}

		// Ignore services other than scion discovery
		if (!(rdata[flag_len + 5] == 20 && std::memcmp(&rdata[flag_len + 6], "x-sciondiscovery:tcp", 20) == 0)) {
			continue;
		}

		// Regex is not empty
		if (rdata[flag_len + 26] != 0) {
			continue;
		}

		const std::uint8_t *comp_target_name = &rdata[flag_len + 27];

		NaptrRecord record;
		if (dn_expand(answer, answer + answerlen, comp_target_name, record.target, sizeof(record.target)) < 0) {
			continue;
		}

		record.order = load_be16(rdata);
		record.preference = load_be16(rdata + 2);
		std::memcpy(record.flag, &rdata[5], flag_len);
		record.flag[flag_len] = 0x0;
		records.push_back(record);
	}

	return 0;
}

int resolve_a(res_state resolver, const char *name, std::uint16_t port, FILE *topology_stream)
{
	std::vector<ARecord> records;
	int ret = query_a_records(resolver, name, records);
	if (ret != 0) {
		return ret;
	}

	ret = -1;
	for (const ARecord &record : records) {
		sockaddr_in addr = {};
		addr.sin_family = AF_INET;
		addr.sin_port = htons(port);
		std::memcpy(&addr.sin_addr, record.ip, 4);

		ret = fetch_topology_from_discovery_server(reinterpret_cast<const sockaddr *>(&addr), topology_stream);
		if (ret == 0) {
			break;
		}
	}

	return ret;
}

int resolve_aaaa(res_state resolver, const char *name, std::uint16_t port, FILE *topology_stream)
{
	std::vector<AaaaRecord> records;
	int ret = query_aaaa_records(resolver, name, records);
	if (ret != 0) {
		return ret;
	}

	ret = -1;
	for (const AaaaRecord &record : records) {
		sockaddr_in6 addr = {};
		addr.sin6_family = AF_INET6;
		addr.sin6_port = htons(port);
		std::memcpy(&addr.sin6_addr, record.ip, 16);

		ret = fetch_topology_from_discovery_server(reinterpret_cast<const sockaddr *>(&addr), topology_stream);
		if (ret == 0) {
			break;
		}
	}

	return ret;
}

// Note: This implementation is an approximation of the GO implementation. However, the GO implementation does not
// exactly implement the sort ordering described in RFC2782.
int compare_srv_records(const void *a, const void *b)
{
	const auto *record_one = static_cast<const SrvRecord *>(a);
	const auto *record_two = static_cast<const SrvRecord *>(b);

	if (record_one->priority < record_two->priority) {
		return -1;
	}

	if (record_one->priority > record_two->priority) {
		return 1;
	}

	if (record_one->weight == 0 && record_two->weight == 0) {
		return (std::rand() % 2) == 0;
	}

	return (std::rand() % (record_one->weight + record_two->weight)) - record_one->weight;
}

int resolve_srv(res_state resolver, const char *name, FILE *topology_stream)
{
	std::vector<SrvRecord> records;
	int ret = query_srv_records(resolver, name, records);
	if (ret != 0) {
		return ret;
	}

	// sort records according to SRV record sorting
	std::qsort(records.data(), records.size(), sizeof(SrvRecord), compare_srv_records);

	ret = -1;
	for (const SrvRecord &record : records) {
		ret = resolve_aaaa(resolver, record.target, record.port, topology_stream);
		if (ret == 0) {
			break;
		}

		ret = resolve_a(resolver, record.target, record.port, topology_stream);
		if (ret == 0) {
			break;
		}
	}

	return ret;
}

int resolve_ptr(res_state resolver, const char *name, FILE *topology_stream)
{
	std::vector<PtrRecord> records;
	int ret = query_ptr_records(resolver, name, records);
	if (ret != 0) {
		return ret;
	}

	ret = -1;
	for (const PtrRecord &record : records) {
		ret = resolve_srv(resolver, record.target, topology_stream);
		if (ret == 0) {
			break;
		}
	}

	return ret;
}

int compare_naptr_records(const void *a, const void *b)
{
	const auto *record_one = static_cast<const NaptrRecord *>(a);
	const auto *record_two = static_cast<const NaptrRecord *>(b);

	if (record_one->order < record_two->order) {
		return -1;
	}

	if (record_one->order > record_two->order) {
		return 1;
	}

	return record_one->preference - record_two->preference;
}

int resolve_naptr(res_state resolver, const char *name, std::size_t depth, FILE *topology_stream)
{
	if (depth > kMaxNaptrRecursionDepth) {
		return -1;
	}

	std::vector<NaptrRecord> records;
	int ret = query_naptr_records(resolver, name, records);
	if (ret != 0) {
		return ret;
	}

	// sort records according to NAPTR record sorting
	std::qsort(records.data(), records.size(), sizeof(NaptrRecord), compare_naptr_records);

	ret = -1;
	for (const NaptrRecord &record : records) {
		if (std::strcmp(record.flag, "A") == 0) {
			ret = resolve_aaaa(resolver, record.target, kDiscoveryServerDefaultPort, topology_stream);
			if (ret == 0) {
				break;
			}

			ret = resolve_a(resolver, record.target, kDiscoveryServerDefaultPort, topology_stream);
			if (ret == 0) {
				break;
			}
		} else if (std::strcmp(record.flag, "S") == 0) {
			ret = resolve_srv(resolver, record.target, topology_stream);
			if (ret == 0) {
				break;
			}
		} else if (std::strcmp(record.flag, "") == 0) {
			ret = resolve_naptr(resolver, record.target, depth + 1, topology_stream);
			if (ret == 0) {
				break;
			}
		}
	}

	return ret;
}

// The name below the domain where the discovery service is announced.
std::string discovery_name(const char *domain)
{
	return std::string("_sciondiscovery._tcp.") + domain;
}

// Locates the discovery server with DNS (SRV, DNS-SD PTR and NAPTR records, in this order) and downloads the
// topology file from it into a buffer that malloc allocates (closing the stream finalizes it). Returns 0 on success.
int locate_discovery_server_and_fetch_topology(char **topology_buffer, std::size_t *topology_buffer_len)
{
	struct __res_state resolver;
	int ret = res_ninit(&resolver);
	if (ret != 0) {
		res_nclose(&resolver);
		return ret;
	}

	// Try to extract the domain from the domain search list
	const char *domain = nullptr;
	for (int i = 0; resolver.dnsrch[i] != nullptr; i++) {
		if (std::strcmp(resolver.dnsrch[i], "localdomain") != 0) {
			domain = resolver.dnsrch[i];
			break;
		}
	}

	if (domain == nullptr) {
		// Search domain unknown, cannot use DNS to search the discovery server
		ret = -1;
	} else {
		FILE *topology_stream = open_memstream(topology_buffer, topology_buffer_len);
		if (topology_stream == nullptr) {
			ret = -1;
		} else {
			const std::string name = discovery_name(domain);
			ret = resolve_srv(&resolver, name.c_str(), topology_stream);
			if (ret != 0) {
				ret = resolve_ptr(&resolver, name.c_str(), topology_stream);
			}
			if (ret != 0) {
				ret = resolve_naptr(&resolver, domain, 0, topology_stream);
			}
			(void)std::fclose(topology_stream);
		}
	}

	res_nclose(&resolver);

	return ret;
}

} // namespace

Error bootstrap(const char *topology_path)
{
	char *topology_buffer = nullptr;
	std::size_t topology_buffer_len = 0;

	Error ret = locate_discovery_server_and_fetch_topology(&topology_buffer, &topology_buffer_len);
	if (ret != 0) {
		ret = SCION_ERR_BOOTSTRAPPING_FAIL;
	} else {
		FILE *topology_output_stream = std::fopen(topology_path, "w");
		if (topology_output_stream == nullptr) {
			ret = SCION_ERR_FILE_NOT_FOUND;
		} else {
			const std::size_t nwrite
				= std::fwrite(topology_buffer, sizeof(*topology_buffer), topology_buffer_len, topology_output_stream);
			if (nwrite != topology_buffer_len) {
				ret = SCION_ERR_BOOTSTRAPPING_FAIL;
			}
			(void)std::fclose(topology_output_stream);
		}
	}

	std::free(topology_buffer);

	return ret;
}

} // namespace scion

extern "C" {

int scion_bootstrap(const char *topology_path)
{
	return scion::bootstrap(topology_path);
}

} // extern "C"
