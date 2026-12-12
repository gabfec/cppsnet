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

// The topology of the endhost API (control_plane/endhost_api/topology_api.c of csnet).

#include "scion/scion_topology.h"

#include <cassert>
#include <cstddef>
#include <cstdint>
#include <new>
#include <string_view>
#include <sys/socket.h>
#include <utility>
#include <vector>

#include "control_plane/control_plane.hpp"
#include "control_plane/endhost_api/connectrpc.hpp"
#include "control_plane/topology.hpp"
#include "proto/endhost/v1/underlay.pb-c.h"
#include "util/protobuf.hpp"

namespace scion {

namespace {

constexpr const char kListUnderlaysProcedure[] = "/scion.endhost.v1.UnderlayService/ListUnderlays";

using ListUnderlaysResponse = Message<Scion__Endhost__V1__ListUnderlaysResponse,
	scion__endhost__v1__list_underlays_response__free_unpacked>;

Result<BorderRouter> border_router_from_protobuf(const Scion__Endhost__V1__Router &router)
{
	auto address = connectrpc::parse_address(router.address, false, 0);
	if (!address) {
		return fail(SCION_ERR_TOPOLOGY_INVALID);
	}

	BorderRouter br;
	br.addr = address->addr;
	br.addr_len = address->addr_len;
	br.ifids.assign(router.interfaces, router.interfaces + router.n_interfaces);
	return br;
}

// Finds the local AS from the routers: the AS if it is not 0, or else the only AS of the routers. Older endhost API
// servers send no local ASes.
bool find_ia_of_routers(const Scion__Endhost__V1__UdpUnderlay &udp, scion_ia &ia)
{
	scion_ia found = 0;
	for (std::size_t i = 0; i < udp.n_routers; i++) {
		const scion_ia router_ia = udp.routers[i]->isd_as;
		if (ia != 0 ? router_ia == ia : found == 0 || router_ia == found) {
			found = router_ia;
		} else if (ia == 0) {
			return false;
		}
	}
	if (found == 0) {
		return false;
	}
	ia = found;
	return true;
}

// The topology of a local AS of the UDP/IP underlay: the AS if it is not 0, or else the only local AS
Result<Topology> topology_from_underlays(
	const Scion__Endhost__V1__ListUnderlaysResponse &response, scion_ia ia, sa_family_t server_family)
{
	const Scion__Endhost__V1__UdpUnderlay *udp = response.udp;
	if (udp == nullptr) {
		return fail(SCION_ERR_TOPOLOGY_INVALID);
	}

	bool found = false;
	for (std::size_t i = 0; i < udp->n_local_ases; i++) {
		if (ia == 0 ? udp->n_local_ases == 1 : udp->local_ases[i]->isd_as == ia) {
			ia = udp->local_ases[i]->isd_as;
			found = true;
		}
	}
	if (udp->n_local_ases == 0) {
		found = find_ia_of_routers(*udp, ia);
	}
	if (!found) {
		return fail(SCION_ERR_TOPOLOGY_INVALID);
	}

	Topology topology;
	topology.ia = ia;
	for (std::size_t i = 0; i < udp->n_routers; i++) {
		if (udp->routers[i]->isd_as != ia) {
			continue;
		}

		auto br = border_router_from_protobuf(*udp->routers[i]);
		if (!br) {
			return fail(br.error());
		}
		topology.border_routers.push_back(std::move(*br));
	}

	// The family of the routers, or else of the endhost API
	sa_family_t family = server_family;
	if (!topology.border_routers.empty()) {
		family = topology.border_routers.front().addr.ss_family;
	}
	topology.local_addr_family = family == AF_INET6 ? SCION_AF_INET6 : SCION_AF_INET;
	return topology;
}

// Asks the endhost API for its underlays, and takes the topology of the local AS from them
Result<Topology> fetch_topology(const connectrpc::Server &server, scion_ia ia)
{
	Scion__Endhost__V1__ListUnderlaysRequest request = SCION__ENDHOST__V1__LIST_UNDERLAYS_REQUEST__INIT;
	// 0 asks for all the local ASes
	request.isd_as = ia;

	const std::size_t request_len = scion__endhost__v1__list_underlays_request__get_packed_size(&request);
	// An empty request has no bytes
	std::vector<std::uint8_t> request_buf(request_len + 1);
	(void)scion__endhost__v1__list_underlays_request__pack(&request, request_buf.data());

	auto response_buf = connectrpc::call(server, kListUnderlaysProcedure, { request_buf.data(), request_len });
	if (!response_buf) {
		return fail(response_buf.error());
	}

	ListUnderlaysResponse response(
		scion__endhost__v1__list_underlays_response__unpack(nullptr, response_buf->size(), response_buf->data()));
	if (response == nullptr) {
		return fail(SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID);
	}

	return topology_from_underlays(*response, ia, server.addrs[0].addr.ss_family);
}

} // namespace

Result<Topology> topology_from_endhost_api(std::string_view url, scion_ia ia, const char *ca_file)
{
	auto server = connectrpc::server_init(url, ca_file);
	if (!server) {
		return fail(server.error());
	}

	auto topology = fetch_topology(*server, ia);
	if (!topology) {
		return fail(topology.error());
	}
	topology->endhost_api = std::move(*server);
	topology->control_plane = &kEndhostApi;
	return topology;
}

} // namespace scion

extern "C" {

int scion_topology_from_endhost_api_with_ca(
	struct scion_topology **topology, const char *url, scion_ia ia, const char *ca_file)
{
	assert(topology);
	assert(url);

	auto result = scion::topology_from_endhost_api(url, ia, ca_file);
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

int scion_topology_from_endhost_api(struct scion_topology **topology, const char *url, scion_ia ia)
{
	return scion_topology_from_endhost_api_with_ca(topology, url, ia, nullptr);
}

} // extern "C"
