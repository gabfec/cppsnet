// Copyright 2026 ETH Zurich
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

#include <arpa/inet.h>
#include <cstring>
#include <memory>
#include <netinet/in.h>
#include <string>

#include "common/isd_as.hpp"
#include "control_plane/network.hpp"
#include "control_plane/topology.hpp"
#include "data_plane/underlay.hpp"
#include "scion/scion.h"
#include "testing.hpp"

namespace {

// Frees a topology that the public C API created.
struct TopologyDeleter {
	void operator()(scion_topology *topology) const
	{
		scion_topology_free(topology);
	}
};
using TopologyPtr = std::unique_ptr<scion_topology, TopologyDeleter>;

TopologyPtr load_topology(const char *filename)
{
	const std::string path = test_topology_path(filename);

	scion_topology *topo = nullptr;
	int ret = scion_topology_from_file(&topo, path.c_str());
	REQUIRE(ret == 0);
	REQUIRE(topo != nullptr);
	return TopologyPtr(topo);
}

void assert_load_rejected(const char *filename)
{
	const std::string path = test_topology_path(filename);

	scion_topology *topo = nullptr;
	int ret = scion_topology_from_file(&topo, path.c_str());
	CHECK(ret == SCION_ERR_TOPOLOGY_INVALID);
	CHECK(topo == nullptr);

	// The C++ function reports the same error
	auto result = scion::topology_from_file(path.c_str());
	REQUIRE(!result.has_value());
	CHECK(result.error() == SCION_ERR_TOPOLOGY_INVALID);
}

} // namespace

TEST_CASE("topology_file: minimal")
{
	TopologyPtr topo = load_topology("minimal.json");

	CHECK(scion_topology_get_local_ia(topo.get()) == parse_ia("1-ff00:0:111"));
	CHECK_FALSE(scion::topology_is_local_as_core(*topo));
	CHECK(topo->border_routers.size() == 1);

	auto underlay = scion::topology_next_underlay_hop(*topo, 1);
	CHECK(underlay.has_value());
	underlay = scion::topology_next_underlay_hop(*topo, scion::kInterfaceAny);
	CHECK(underlay.has_value());
	underlay = scion::topology_next_underlay_hop(*topo, 99);
	REQUIRE(!underlay.has_value());
	CHECK(underlay.error() == SCION_ERR_TOPOLOGY_INVALID);
}

TEST_CASE("topology_file: core_as")
{
	TopologyPtr topo = load_topology("core_as.json");

	CHECK(scion::topology_is_local_as_core(*topo));
}

TEST_CASE("topology_file: ipv6_addresses")
{
	TopologyPtr topo = load_topology("ipv6.json");

	auto underlay = scion::topology_next_underlay_hop(*topo, 7);
	REQUIRE(underlay.has_value());
	CHECK(underlay->addr_family == SCION_AF_INET6);
}

// local_addr_family is derived from the control service address, not from any border router - this holds even
// when a border router has a different address family than the control service.
TEST_CASE("topology_file: address_family_comes_from_control_service")
{
	TopologyPtr topo = load_topology("mixed_address_family.json");

	CHECK(topo->local_addr_family == SCION_AF_INET);
}

TEST_CASE("topology_file: missing_isd_as_is_rejected")
{
	assert_load_rejected("missing_isd_as.json");
}

TEST_CASE("topology_file: missing_control_service_is_rejected")
{
	assert_load_rejected("missing_control_service.json");
}

TEST_CASE("topology_file: missing_border_routers_is_rejected")
{
	assert_load_rejected("missing_border_routers.json");
}

TEST_CASE("topology_file: malformed_isd_as_is_rejected")
{
	assert_load_rejected("malformed_isd_as.json");
}

TEST_CASE("topology_file: malformed_control_service_address_is_rejected")
{
	assert_load_rejected("malformed_control_service_address.json");
}

TEST_CASE("topology_file: malformed_border_router_address_is_rejected")
{
	assert_load_rejected("malformed_border_router_address.json");
}

TEST_CASE("topology_file: top_level_non_object_is_rejected")
{
	assert_load_rejected("not_a_json_object.json");
}

TEST_CASE("topology_file: invalid_json_is_rejected")
{
	assert_load_rejected("invalid_json.json");
}

TEST_CASE("topology_file: empty_file_is_rejected")
{
	assert_load_rejected("empty.json");
}

TEST_CASE("topology_file: nonexistent_file_is_rejected")
{
	scion_topology *topo = nullptr;
	int ret = scion_topology_from_file(&topo, "/nonexistent/path/topology.json");
	CHECK(ret == SCION_ERR_FILE_NOT_FOUND);
	CHECK(topo == nullptr);

	auto result = scion::topology_from_file("/nonexistent/path/topology.json");
	REQUIRE(!result.has_value());
	CHECK(result.error() == SCION_ERR_FILE_NOT_FOUND);
}

// Regression test for a bug where scion_topology_from_file only kept the first interface of each border router.
// multiple_interfaces_per_border_router.json has two interfaces per border router (104+101, 105+103, 100+102);
// all six must be reachable via topology_next_underlay_hop.
TEST_CASE("topology_file: multiple_interfaces_per_border_router")
{
	TopologyPtr topo = load_topology("multiple_interfaces_per_border_router.json");

	const scion_ifid all_ifids[] = { 104, 101, 105, 103, 100, 102 };
	for (scion_ifid ifid : all_ifids) {
		auto underlay = scion::topology_next_underlay_hop(*topo, ifid);
		CHECK(underlay.has_value());
	}
}

TEST_CASE("topology_file: missing_interfaces_is_rejected")
{
	assert_load_rejected("missing_interfaces.json");
}

// ---- tests of the C++ functions and of the network ----

TEST_CASE("topology_file: from_json")
{
	const char json[] = R"({
		"attributes": ["core", "issuing"],
		"isd_as": "2-ff00:0:222",
		"control_service": { "cs": { "addr": "10.1.2.3:31000" } },
		"border_routers": {
			"br-a": { "internal_addr": "10.1.2.4:31002", "interfaces": { "5": { "mtu": 1400 }, "6": {} } },
			"br-b": { "internal_addr": "[fd00::1]:31004", "interfaces": { "7": {} } }
		}
	})";

	auto topo = scion::topology_from_json(json);
	REQUIRE(topo.has_value());
	CHECK(topo->ia == parse_ia("2-ff00:0:222"));
	CHECK(topo->local_core);
	CHECK(topo->local_addr_family == SCION_AF_INET);
	REQUIRE(topo->border_routers.size() == 2);
	CHECK(topo->border_routers[0].ifids == std::vector<scion_ifid>{ 5, 6 });
	CHECK(topo->border_routers[1].ifids == std::vector<scion_ifid>{ 7 });

	// The addresses
	const auto *cs = reinterpret_cast<const sockaddr_in *>(&topo->cs_addr);
	CHECK(topo->cs_addr_len == sizeof(sockaddr_in));
	CHECK(cs->sin_family == AF_INET);
	CHECK(ntohs(cs->sin_port) == 31000);
	CHECK(cs->sin_addr.s_addr == htonl(0x0a010203));

	const auto *br_b = reinterpret_cast<const sockaddr_in6 *>(&topo->border_routers[1].addr);
	CHECK(topo->border_routers[1].addr_len == sizeof(sockaddr_in6));
	CHECK(br_b->sin6_family == AF_INET6);
	CHECK(ntohs(br_b->sin6_port) == 31004);

	// Next hops
	auto underlay = scion::topology_next_underlay_hop(*topo, 7);
	REQUIRE(underlay.has_value());
	CHECK(underlay->addr_family == SCION_AF_INET6);
	CHECK(underlay->addrlen == sizeof(sockaddr_in6));
	// Any interface selects the first border router
	underlay = scion::topology_next_underlay_hop(*topo, scion::kInterfaceAny);
	REQUIRE(underlay.has_value());
	CHECK(underlay->addr_family == SCION_AF_INET);
}

TEST_CASE("topology_file: from_json_rejects_malformed_documents")
{
	// Every one of these is not a valid topology
	const char *invalid[] = {
		"",
		"[]",
		"{",
		R"({"isd_as": "1-ff00:0:111"})",
		// the control service has no instances
		R"({"isd_as": "1-ff00:0:111", "control_service": {}, "border_routers": {}})",
		// the address of the control service has no port
		R"({"isd_as": "1-ff00:0:111", "control_service": {"cs": {"addr": "127.0.0.1"}}, "border_routers": {}})",
		R"({"isd_as": "1-ff00:0:111", "control_service": {"cs": {"addr": "127.0.0.1:"}}, "border_routers": {}})",
		R"({"isd_as": "1-ff00:0:111", "control_service": {"cs": {"addr": "[::1:5"}}, "border_routers": {}})",
		// the control service address is not an IP address
		R"({"isd_as": "1-ff00:0:111", "control_service": {"cs": {"addr": "example.com:80"}}, "border_routers": {}})",
		// the ISD-AS is not valid
		R"({"isd_as": "x", "control_service": {"cs": {"addr": "127.0.0.1:1"}}, "border_routers": {}})",
		// a border router without address
		R"({"isd_as": "1-ff00:0:111", "control_service": {"cs": {"addr": "127.0.0.1:1"}},
		    "border_routers": {"br": {"interfaces": {"1": {}}}}})",
	};
	for (const char *json : invalid) {
		CAPTURE(json);
		auto topo = scion::topology_from_json(json);
		REQUIRE(!topo.has_value());
		CHECK(topo.error() == SCION_ERR_TOPOLOGY_INVALID);
	}
}

TEST_CASE("topology_file: from_json_without_border_routers_is_empty")
{
	// An empty object of border routers is valid, but no interface can be reached
	auto topo = scion::topology_from_json(
		R"({"isd_as": "1-ff00:0:111", "control_service": {"cs": {"addr": "127.0.0.1:1"}}, "border_routers": {}})");
	REQUIRE(topo.has_value());
	CHECK(topo->border_routers.empty());
	auto underlay = scion::topology_next_underlay_hop(*topo, scion::kInterfaceAny);
	REQUIRE(!underlay.has_value());
	CHECK(underlay.error() == SCION_ERR_TOPOLOGY_INVALID);
}

TEST_CASE("topology_file: json_ends_at_the_first_nul")
{
	// csnet parses a C string, anything after a NUL byte is ignored
	std::string json
		= R"({"isd_as": "1-ff00:0:111", "control_service": {"cs": {"addr": "127.0.0.1:1"}}, "border_routers": {}})";
	json.push_back('\0');
	json += "garbage";
	CHECK(scion::topology_from_json(json).has_value());
}

TEST_CASE("topology_file: too_many_tokens_are_rejected")
{
	// 1024 tokens fit, more do not
	std::string json = R"({"isd_as": "1-ff00:0:111", "control_service": {"cs": {"addr": "127.0.0.1:1"}},
	    "border_routers": {)";
	for (int i = 0; i < 400; i++) {
		if (i > 0) {
			json += ",";
		}
		json += "\"br" + std::to_string(i) + R"(": {"internal_addr": "127.0.0.1:1", "interfaces": {"1": {}}})";
	}
	json += "}}";
	auto topo = scion::topology_from_json(json);
	REQUIRE(!topo.has_value());
	CHECK(topo.error() == SCION_ERR_TOPOLOGY_INVALID);
}

TEST_CASE("network: create_and_free")
{
	TopologyPtr topo = load_topology("ipv6.json");
	CHECK(topo->local_addr_family == SCION_AF_INET6);

	struct scion_network *net = nullptr;
	REQUIRE(scion_network(&net, topo.get()) == 0);
	REQUIRE(net != nullptr);
	CHECK(net->topology == topo.get());
	CHECK(scion_network_get_local_addr_family(net) == SCION_AF_INET6);
	scion_network_free(net);

	// Freeing nothing is fine
	scion_network_free(nullptr);
	scion_topology_free(nullptr);
}
