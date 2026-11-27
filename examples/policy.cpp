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

#include <array>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <span>
#include <utility>

#include <scion/scion.hpp>

using scion::api::AddressFamily;
using scion::api::Ia;
using scion::api::Network;
using scion::api::PathCollection;
using scion::api::PathView;
using scion::api::Policy;
using scion::api::Socket;
using scion::api::SocketAddress;
using scion::api::Topology;

namespace
{

// A policy that only allows the paths with a number of hops, and prefers those with a high MTU
Policy hops_policy(std::size_t num_hops)
{
	return [num_hops](PathCollection &paths) {
		// only use paths that have exactly the required number of hops
		paths.filter([num_hops](PathView path) { return path.hop_count() == num_hops; });
		// sort paths with descending MTU
		paths.sort([](PathView a, PathView b) { return a.mtu() > b.mtu(); });
	};
}

} // namespace

int main()
{
	std::printf("\nHello SCION on Linux\n\n");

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
		std::printf("ERROR: Invalid destination address with error code: %d\n", std::to_underlying(dst_addr.error()));
		return EXIT_FAILURE;
	}
	const Ia dst_ia(0x2ff0000000222);

	auto socket = Socket::open(*network, AddressFamily::Ipv4);
	if (!socket) {
		std::printf("ERROR: Socket setup failed with error code: %d\n", std::to_underlying(socket.error()));
		return EXIT_FAILURE;
	}

	// Print the path of each packet that is sent
	socket->set_debug(true);

	if (auto set = socket->set_policy(hops_policy(9)); !set) {
		std::printf("ERROR: Setting socket policy failed with error code: %d\n", std::to_underlying(set.error()));
		return EXIT_FAILURE;
	}

	if (auto connected = socket->connect(*dst_addr, dst_ia); !connected) {
		std::printf("ERROR: Socket connect failed with error code: %d\n", std::to_underlying(connected.error()));
		return EXIT_FAILURE;
	}

	// ### Send and Receive ###
	const char tx_buf[] = "Hello, Scion! (from Linux)";
	auto sent = socket->send(scion::api::as_bytes(tx_buf));
	if (!sent) {
		std::printf("ERROR: Send failed with error code: %d\n", std::to_underlying(sent.error()));
		return EXIT_FAILURE;
	}
	std::printf("[Sent %zu bytes]: \"%s\"\n", *sent, tx_buf);

	std::array<char, 200> rx_buf{};
	auto received = socket->receive(std::as_writable_bytes(std::span(rx_buf).first(rx_buf.size() - 1)));
	if (!received) {
		std::printf("ERROR: Receive failed with error code: %d\n", std::to_underlying(received.error()));
		return EXIT_FAILURE;
	}
	rx_buf[*received] = '\0';
	std::printf("[Received %zu bytes]: \"%s\"\n", *received, rx_buf.data());

	std::printf("\nDone.\n");

	return EXIT_SUCCESS;
}
