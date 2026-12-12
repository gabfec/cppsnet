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
#pragma once

#include <cstddef>
#include <string_view>
#include <sys/socket.h>
#include <vector>

#include "common/isd_as.hpp"
#include "control_plane/endhost_api/connectrpc.hpp"
#include "data_plane/underlay.hpp"
#include "error.hpp"
#include "scion/scion.h"
#include "scion/scion_topology.h"

namespace scion {

// An API of the control plane, see control_plane/control_plane.hpp
struct ControlPlane;

/** The interface ID that matches any border router: topology_next_underlay_hop() then returns the first one. */
inline constexpr scion_ifid kInterfaceAny = 0;

/** A border router of the local AS (struct scion_border_router of csnet). */
struct BorderRouter {
	/** The IDs of the interfaces the router serves. */
	std::vector<scion_ifid> ifids;
	/** The address the router receives SCION packets at. */
	sockaddr_storage addr{};
	socklen_t addr_len = 0;
};

} // namespace scion

/**
 * The topology of the local AS, the type behind the opaque struct scion_topology of the C API (struct scion_topology of
 * csnet), defined at global scope under its C name. Use the alias scion::Topology in C++ code. Value type (move only,
 * as it owns the TLS configuration of an https endhost API): tests build topologies by filling the members.
 */
struct scion_topology {
	/** The ISD-AS of the local AS. */
	scion_ia ia = 0;
	/** Whether the local AS is a core AS. */
	bool local_core = false;
	/** The address of the control service. */
	sockaddr_storage cs_addr{};
	socklen_t cs_addr_len = 0;
	/** The server of the endhost API, if it is the API of the control plane. */
	scion::connectrpc::Server endhost_api;
	/** The address family of the addresses in the topology (all of them must have the same one). */
	scion_addr_family local_addr_family = SCION_AF_INET;
	std::vector<scion::BorderRouter> border_routers;
	/** The API of the control plane of the local AS, which the function that creates the topology chooses. */
	const scion::ControlPlane *control_plane = nullptr;
};

namespace scion {

using Topology = ::scion_topology;

/**
 * Parses the contents of a topology.json file (control_service/topology_file.cpp, jsmn tokenizer, lib/util/jsmn.h).
 * Fields that the library does not use are ignored. Errors: SCION_ERR_TOPOLOGY_INVALID (not a JSON object, a field is
 * missing or malformed: isd_as, control_service, border_routers with their interfaces and addresses; more than 1024
 * JSON tokens). The address families may differ: local_addr_family is the one of the control service address (as
 * csnet).
 */
[[nodiscard]] Result<Topology> topology_from_json(std::string_view json);

/** Reads and parses a topology file. SCION_ERR_FILE_NOT_FOUND if it cannot be opened, else like topology_from_json. */
[[nodiscard]] Result<Topology> topology_from_file(const char *path);

/**
 * Creates a topology with the endhost API of the local AS (endhost_api/topology_api.cpp), which tells the topology
 * the routers of the AS (implements scion_topology_from_endhost_api()). The URL is "http://<host>[:<port>][/<prefix>]"
 * or "https://<host>[:<port>][/<prefix>]", ia the local AS or 0 if the endhost API serves only one AS, ca_file the
 * PEM file of the CA certificates that verify an https endhost API, or nullptr for those of the system (implements
 * scion_topology_from_endhost_api_with_ca()). Errors: SCION_ERR_ADDR_INVALID for an invalid URL,
 * SCION_ERR_FILE_NOT_FOUND and SCION_ERR_TLS_SETUP_FAIL for CA certificates that cannot be read or are invalid,
 * SCION_ERR_TOPOLOGY_INVALID if the endhost API does not serve the AS, or serves several ASes and ia is 0,
 * SCION_ERR_CONTROL_SERVICE_CONNECT_FAIL if the name of the host cannot be looked up, and the errors of
 * connectrpc::call().
 */
[[nodiscard]] Result<Topology> topology_from_endhost_api(
	std::string_view url, scion_ia ia, const char *ca_file = nullptr);

/**
 * Determines the underlay of the next hop for an interface: the border router that serves the interface. With
 * kInterfaceAny the first border router is used. SCION_ERR_TOPOLOGY_INVALID if no router serves the interface.
 */
[[nodiscard]] Result<Underlay> topology_next_underlay_hop(const Topology &topology, scion_ifid ifid);

/** Whether the local AS is a core AS. */
[[nodiscard]] inline bool topology_is_local_as_core(const Topology &topology) noexcept
{
	return topology.local_core;
}

} // namespace scion
