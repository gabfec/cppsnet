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

#include <cstdio>
#include <cstdlib>
#include <sys/socket.h>
#include <utility>

#include <scion/scion.hpp>

using scion::api::AddressFamily;
using scion::api::Error;
using scion::api::Ia;
using scion::api::Network;
using scion::api::Socket;
using scion::api::SocketAddress;
using scion::api::Topology;

namespace
{

void print_error(const char *function, Error error)
{
	std::printf("%s failed: (code %d, '%s')\n", function, std::to_underlying(error), scion::api::error_message(error));
}

} // namespace

int main()
{
	auto topology = Topology::from_file("../topology/topology.json");
	if (!topology) {
		std::printf("ERROR: Topology init failed with error code: %d\n", std::to_underlying(topology.error()));
		return EXIT_FAILURE;
	}

	auto network = Network::create(std::move(*topology));
	if (!network) {
		std::printf("ERROR: Network init failed with error code: %d\n", std::to_underlying(network.error()));
		return EXIT_FAILURE;
	}

	auto dst_addr = SocketAddress::parse("fd00:f00d:cafe::7f00:55", 31000);
	if (!dst_addr) {
		print_error("SocketAddress::parse", dst_addr.error());
		return EXIT_FAILURE;
	}
	const Ia dst_ia(0x2ff0000000222);

	auto socket = Socket::open(*network, AddressFamily::Ipv4);
	if (!socket) {
		print_error("Socket::open", socket.error());
		return EXIT_FAILURE;
	}

	const auto msg = scion::api::as_bytes("Hello!");

	// Unbound, non-connected socket
	if (auto sent = socket->send_to(msg, *dst_addr, dst_ia); !sent) {
		print_error("Socket::send_to", sent.error());
		return EXIT_FAILURE;
	}

	if (auto sent = socket->send(msg); sent || sent.error() != Error::NotConnected) {
		if (sent) {
			std::printf("Socket::send should have failed, but sent %zu bytes\n", *sent);
		} else {
			std::printf("Socket::send should have failed, but got: (code %d, '%s')\n", std::to_underlying(sent.error()),
				scion::api::error_message(sent.error()));
		}
		return EXIT_FAILURE;
	}

	// Unbound, connected socket
	if (auto connected = socket->connect(*dst_addr, dst_ia); !connected) {
		print_error("Socket::connect", connected.error());
		return EXIT_FAILURE;
	}

	// Bound, connected socket
	if (auto sent = socket->send(msg); !sent) {
		print_error("Socket::send", sent.error());
		return EXIT_FAILURE;
	}

	// The options of the underlying socket
	if (auto error = socket->get_option<int>(SOL_SOCKET, SO_ERROR); !error) {
		print_error("Socket::get_option", error.error());
		return EXIT_FAILURE;
	}

	if (auto set = socket->set_option(SOL_SOCKET, SO_BROADCAST, 1); !set) {
		print_error("Socket::set_option", set.error());
		return EXIT_FAILURE;
	}

	auto broadcast = socket->get_option<int>(SOL_SOCKET, SO_BROADCAST);
	if (!broadcast) {
		print_error("Socket::get_option", broadcast.error());
		return EXIT_FAILURE;
	}
	if (*broadcast != 1) {
		std::printf("socket option value not correct\n");
		return EXIT_FAILURE;
	}

	std::printf("\nDone.\n");

	return EXIT_SUCCESS;
}
