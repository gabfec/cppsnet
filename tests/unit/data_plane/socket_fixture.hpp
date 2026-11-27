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

#include <cstdint>
#include <netinet/in.h>
#include <vector>

#include "control_plane/network.hpp"
#include "control_plane/topology.hpp"
#include "data_plane/socket.hpp"
#include "scion/scion.h"

// The tests only use loopback sockets in the local AS. A path within the local AS is empty, so it is created without a
// control service and packets go straight to the destination address.

/**
 * A topology with one border router, a network and the sockets that a test opens. The sockets are closed when the
 * fixture is destroyed. Not copyable and not movable: the network points to the topology.
 */
struct SocketFixture {
	scion::Topology topology;
	scion::Network network;
	std::vector<scion::Socket *> sockets;

	SocketFixture();
	~SocketFixture();
	SocketFixture(const SocketFixture &) = delete;
	SocketFixture &operator=(const SocketFixture &) = delete;

	/** Opens an IPv4 socket of the network, which is closed with the fixture. */
	scion::Socket *open_socket(int type, scion_proto protocol);

	scion_ia local_ia() const;
};

sockaddr_in loopback_addr(std::uint16_t port);

/** Binds the socket to an ephemeral loopback port. */
void bind_loopback(scion::Socket *sock);

/** Returns the address a bound socket is bound to. */
sockaddr_in bound_address(scion::Socket *sock);

void set_receive_timeout(scion::Socket *sock, long milliseconds);

/**
 * The kernel enables the software receive timestamps in the background when the first socket asks for them. A packet
 * that arrives right after the socket option is set may not get a timestamp, so wait a bit.
 */
void wait_for_kernel_timestamping();
