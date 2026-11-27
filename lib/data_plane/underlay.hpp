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

#include <sys/socket.h>

#include "error.hpp"
#include "scion/scion.h"

namespace scion {

/** The address of the next hop of a path in the underlay network, a border router (struct scion_underlay). */
struct Underlay {
	scion_addr_family addr_family = SCION_AF_INET;
	sockaddr_storage addr{};
	socklen_t addrlen = 0;
};

/**
 * Determines which source address can be used to communicate with the underlay: opens a datagram socket, connects it
 * to the underlay address and reads its local address with getsockname().
 * @param[in] underlay The underlay to reach.
 * @param[out] addr Receives the local address.
 * @param[in,out] addrlen The size of addr on input, the size of the address on output.
 * @return kOk or SCION_ERR_GENERIC if the socket cannot be created or connected or the name cannot be read.
 */
[[nodiscard]] Error underlay_probe(const Underlay &underlay, sockaddr *addr, socklen_t *addrlen);

} // namespace scion
