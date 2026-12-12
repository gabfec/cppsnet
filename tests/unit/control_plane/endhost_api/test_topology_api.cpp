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
#include <netinet/in.h>
#include <cstdint>
#include <string>
#include <vector>

#include "common/isd_as.hpp"
#include "control_plane/endhost_api/mock_server.hpp"
#include "control_plane/topology.hpp"
#include "data_plane/underlay.hpp"
#include "proto/endhost/v1/underlay.pb-c.h"
#include "scion/scion.h"
#include "scion/scion_topology.h"
#include "testing.hpp"

namespace {

const std::string kListUnderlaysPath = "/api/scion.endhost.v1.UnderlayService/ListUnderlays";

// Creates a topology from a mock server that answers with the underlays, over TLS with the test CA if it should
int create_topology(scion_ia ia, std::size_t n_local_ases, scion_topology **topology, bool tls = false)
{
	Scion__Endhost__V1__ListUnderlaysRequest request = SCION__ENDHOST__V1__LIST_UNDERLAYS_REQUEST__INIT;
	request.isd_as = ia;
	std::vector<std::uint8_t> request_buf(scion__endhost__v1__list_underlays_request__get_packed_size(&request));
	(void)scion__endhost__v1__list_underlays_request__pack(&request, request_buf.data());
	const std::vector<MockReply> replies{ { .path = kListUnderlaysPath,
		.request = request_buf,
		.response = mock_underlays_response(n_local_ases) } };
	if (tls) {
		MockServer mock(replies, MockTls{ "server.pem" });
		const std::string ca = mock_tls_file("ca.pem");
		const int ret = scion_topology_from_endhost_api_with_ca(topology, mock.url().c_str(), ia, ca.c_str());
		mock.stop();
		return ret;
	}
	MockServer mock(replies);
	const int ret = scion_topology_from_endhost_api(topology, mock.url().c_str(), ia);
	mock.stop();
	return ret;
}

} // namespace

TEST_CASE("topology_api: topology_of_the_only_local_as")
{
	scion_topology *topology;
	REQUIRE(create_topology(0, 1, &topology) == 0);

	CHECK(scion_topology_get_local_ia(topology) == parse_ia("1-ff00:0:111"));
	CHECK(topology->local_addr_family == SCION_AF_INET);

	auto underlay = scion::topology_next_underlay_hop(*topology, 2);
	REQUIRE(underlay.has_value());
	const auto &addr = reinterpret_cast<const sockaddr_in &>(underlay->addr);
	CHECK(ntohs(addr.sin_port) == 30042);
	CHECK(addr.sin_addr.s_addr == htonl(0xc0000201));
	// The router of the other AS is not a next hop
	CHECK(result_code(scion::topology_next_underlay_hop(*topology, 3)) == SCION_ERR_TOPOLOGY_INVALID);

	scion_topology_free(topology);
}

TEST_CASE("topology_api: topology_of_one_of_several_local_ases")
{
	scion_topology *topology;
	REQUIRE(create_topology(parse_ia("1-ff00:0:112"), 2, &topology) == 0);

	CHECK(scion_topology_get_local_ia(topology) == parse_ia("1-ff00:0:112"));
	CHECK(topology->local_addr_family == SCION_AF_INET6);

	scion_topology_free(topology);
}

TEST_CASE("topology_api: topology_needs_a_local_as")
{
	scion_topology *topology;
	CHECK(create_topology(0, 2, &topology) == SCION_ERR_TOPOLOGY_INVALID);
	CHECK(create_topology(parse_ia("1-ff00:0:113"), 1, &topology) == SCION_ERR_TOPOLOGY_INVALID);
}

// Older endhost API servers send no local ASes: the AS of the routers is the local AS
TEST_CASE("topology_api: topology_without_local_ases")
{
	scion_topology *topology;
	REQUIRE(create_topology(parse_ia("1-ff00:0:111"), 0, &topology) == 0);
	CHECK(scion_topology_get_local_ia(topology) == parse_ia("1-ff00:0:111"));
	CHECK(scion::topology_next_underlay_hop(*topology, 2).has_value());
	scion_topology_free(topology);

	// The routers are of two ASes, so no AS is the only one
	CHECK(create_topology(0, 0, &topology) == SCION_ERR_TOPOLOGY_INVALID);
	CHECK(create_topology(parse_ia("1-ff00:0:113"), 0, &topology) == SCION_ERR_TOPOLOGY_INVALID);
}

// The endhost API over https, with the CA of its certificate
TEST_CASE("topology_api: topology_over_https")
{
	scion_topology *topology;
	REQUIRE(create_topology(0, 1, &topology, true) == 0);

	CHECK(scion_topology_get_local_ia(topology) == parse_ia("1-ff00:0:111"));
	auto underlay = scion::topology_next_underlay_hop(*topology, 2);
	REQUIRE(underlay.has_value());
	CHECK(ntohs(reinterpret_cast<const sockaddr_in &>(underlay->addr).sin_port) == 30042);

	scion_topology_free(topology);
}
