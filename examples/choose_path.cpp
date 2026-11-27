// Copyright 2024 ETH Zurich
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
#include <cstdio>
#include <cstdlib>
#include <span>
#include <utility>

#include <scion/scion.hpp>

using scion::api::AddressFamily;
using scion::api::Ia;
using scion::api::Network;
using scion::api::PathView;
using scion::api::Socket;
using scion::api::SocketAddress;
using scion::api::Topology;

namespace
{

bool select_path(PathView path)
{
	return path.hop_count() == 8 && path.mtu() == 1400;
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

	// ### Select path and set path ###
	auto paths = network->fetch_paths(dst_ia, { .debug = true });
	if (!paths) {
		std::printf("ERROR: Failed to fetch paths with error code: %d\n", std::to_underlying(paths.error()));
		return EXIT_FAILURE;
	}

	const auto path = paths->find(select_path);
	if (!path) {
		std::printf("ERROR: Failed to find path meeting criteria\n");
		return EXIT_FAILURE;
	}

	// ### Send and Receive ###
	const char tx_buf[] = "Hello, Scion!";
	std::printf("Using Path:\n");
	path->print();
	auto sent = socket->send_to(scion::api::as_bytes(tx_buf), *dst_addr, dst_ia, *path);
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

	return EXIT_SUCCESS;
}
