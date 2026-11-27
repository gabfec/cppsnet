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

#include "data_plane/socket_fixture.hpp"

#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include "control_plane/network.hpp"
#include "data_plane/socket.hpp"
#include "testing.hpp"

SocketFixture::SocketFixture()
{
	topology.ia = parse_ia("1-ff00:0:110");
	topology.local_addr_family = SCION_AF_INET;

	// The socket determines its source address by connecting to a border router.
	scion::BorderRouter br;
	br.ifids.push_back(1);
	auto *br_addr = reinterpret_cast<sockaddr_in *>(&br.addr);
	br_addr->sin_family = AF_INET;
	br_addr->sin_port = htons(30042);
	br_addr->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	br.addr_len = sizeof(*br_addr);
	topology.border_routers.push_back(br);

	network.topology = &topology;
}

SocketFixture::~SocketFixture()
{
	for (scion::Socket *sock : sockets) {
		scion_close(sock);
	}
}

scion::Socket *SocketFixture::open_socket(int type, scion_proto protocol)
{
	scion::Socket *sock = nullptr;
	REQUIRE(scion_socket(&sock, SCION_AF_INET, type, protocol, &network) == 0);
	sockets.push_back(sock);
	return sock;
}

scion_ia SocketFixture::local_ia() const
{
	return scion_topology_get_local_ia(&topology);
}

sockaddr_in loopback_addr(std::uint16_t port)
{
	sockaddr_in addr{};
	addr.sin_family = AF_INET;
	addr.sin_port = htons(port);
	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	return addr;
}

void bind_loopback(scion::Socket *sock)
{
	sockaddr_in addr = loopback_addr(0);
	REQUIRE(scion_bind(sock, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) == 0);
}

sockaddr_in bound_address(scion::Socket *sock)
{
	sockaddr_in addr;
	socklen_t len = sizeof(addr);
	REQUIRE(scion_getsockname(sock, reinterpret_cast<sockaddr *>(&addr), &len, nullptr) == 0);
	return addr;
}

void set_receive_timeout(scion::Socket *sock, long milliseconds)
{
	timeval timeout{};
	timeout.tv_sec = milliseconds / 1000;
	timeout.tv_usec = (milliseconds % 1000) * 1000;
	REQUIRE(scion_setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0);
}

void wait_for_kernel_timestamping()
{
	(void)usleep(50 * 1000);
}
