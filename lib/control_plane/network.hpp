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

#include <memory>

#include "control_plane/network_trcs.hpp"
#include "control_plane/topology.hpp"
#include "scion/scion.h"

/**
 * A SCION network, the type behind the opaque struct scion_network of the C API. It does not own the topology: the
 * topology must outlive the network (as in csnet). Alias: scion::Network.
 */
struct scion_network {
	const scion_topology *topology = nullptr;
	/** The TRCs that the control plane is verified with, nullptr if the network has none. */
	std::unique_ptr<scion::TrcStore> trcs;
};

namespace scion {

// The elaborated type specifier is needed: the C API also has a function named scion_network().
using Network = struct ::scion_network;

} // namespace scion
