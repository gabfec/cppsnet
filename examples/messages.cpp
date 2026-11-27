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
#include <cstdio>
#include <cstdlib>
#include <span>
#include <utility>

#include <scion/scion.hpp>

using scion::api::AddressFamily;
using scion::api::Ia;
using scion::api::Network;
using scion::api::Socket;
using scion::api::SocketAddress;
using scion::api::Topology;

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

	if (auto connected = socket->connect(*dst_addr, dst_ia); !connected) {
		std::printf("ERROR: Socket connect failed with error code: %d\n", std::to_underlying(connected.error()));
		return EXIT_FAILURE;
	}

	// The data of the message is gathered from two buffers
	const char chunk_1[] = "Hello, Scion! (from Linux) ";
	const char chunk_2[] = "Please remember that...";
	const std::array<std::span<const std::byte>, 2> data{ scion::api::as_bytes(chunk_1),
		scion::api::as_bytes(chunk_2) };

	// ### Send and Receive ###
	auto sent = socket->send_message(data);
	if (!sent) {
		std::printf("ERROR: Send failed with error code: %d\n", std::to_underlying(sent.error()));
		return EXIT_FAILURE;
	}
	std::printf("[Sent %zu bytes]: '%s', '%s'\n", *sent, chunk_1, chunk_2);

	// The received data is scattered over three buffers, each keeps a terminating zero
	std::array<char, 14> rcv_chunk_1{};
	std::array<char, 21> rcv_chunk_2{};
	std::array<char, 100> rcv_chunk_3{};
	const std::array<std::span<std::byte>, 3> rcv_data{
		std::as_writable_bytes(std::span(rcv_chunk_1).first(rcv_chunk_1.size() - 1)),
		std::as_writable_bytes(std::span(rcv_chunk_2).first(rcv_chunk_2.size() - 1)),
		std::as_writable_bytes(std::span(rcv_chunk_3).first(rcv_chunk_3.size() - 1)),
	};

	auto received = socket->receive_message(rcv_data);
	if (!received) {
		std::printf("ERROR: Receive failed with error code: %d\n", std::to_underlying(received.error()));
		return EXIT_FAILURE;
	}
	std::printf("[Received %zu bytes]: '%s', '%s', '%s'\n", *received, rcv_chunk_1.data(), rcv_chunk_2.data(),
		rcv_chunk_3.data());

	std::printf("\nDone.\n");

	return EXIT_SUCCESS;
}
