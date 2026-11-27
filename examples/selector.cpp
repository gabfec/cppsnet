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

#include <array>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <optional>
#include <span>
#include <utility>

#include <scion/scion.hpp>

using scion::api::AddressFamily;
using scion::api::Ia;
using scion::api::Network;
using scion::api::PathCollection;
using scion::api::PathView;
using scion::api::Selector;
using scion::api::Socket;
using scion::api::SocketAddress;
using scion::api::Topology;

namespace
{

// A selector that sends each packet over the next path, and skips the paths that are down. next is the index of the
// path to try first.
Selector round_robin_selector(std::size_t &next)
{
	return [&next](const PathCollection &paths, std::optional<PathView> /* current */) -> std::optional<PathView> {
		const std::size_t num_paths = paths.size();
		if (num_paths == 0) {
			return std::nullopt;
		}

		// Use the next path that is not down, or the next path if all are down
		std::size_t chosen = next % num_paths;
		for (std::size_t i = 0; i < num_paths; i++) {
			const std::size_t candidate = (next + i) % num_paths;
			if (!paths[candidate].is_down()) {
				chosen = candidate;
				break;
			}
		}
		next = chosen + 1;

		std::printf("[Selector] the packet goes over path %zu of %zu\n", chosen, num_paths);
		return paths[chosen];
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

	std::size_t next_path = 0;
	socket->set_selector(round_robin_selector(next_path));

	if (auto connected = socket->connect(*dst_addr, dst_ia); !connected) {
		std::printf("ERROR: Socket connect failed with error code: %d\n", std::to_underlying(connected.error()));
		return EXIT_FAILURE;
	}

	// ### Send and Receive ###
	// Every packet asks the selector for its path, so the packets use different paths
	for (int i = 1; i <= 3; i++) {
		const char tx_buf[] = "Hello, Scion! (from Linux)";
		auto sent = socket->send(scion::api::as_bytes(tx_buf));
		if (!sent) {
			std::printf("ERROR: Send failed with error code: %d\n", std::to_underlying(sent.error()));
			return EXIT_FAILURE;
		}
		std::printf("[Sent packet %d, %zu bytes]: \"%s\"\n", i, *sent, tx_buf);

		std::array<char, 200> rx_buf{};
		auto received = socket->receive(std::as_writable_bytes(std::span(rx_buf).first(rx_buf.size() - 1)));
		if (!received) {
			std::printf("ERROR: Receive failed with error code: %d\n", std::to_underlying(received.error()));
			return EXIT_FAILURE;
		}
		rx_buf[*received] = '\0';
		std::printf("[Received %zu bytes]: \"%s\"\n\n", *received, rx_buf.data());
	}

	std::printf("\nDone.\n");

	return EXIT_SUCCESS;
}
