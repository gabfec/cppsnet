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
#include <optional>
#include <span>
#include <utility>

#include <scion/scion.hpp>

using scion::api::AddressFamily;
using scion::api::Network;
using scion::api::Path;
using scion::api::Protocol;
using scion::api::ReceivedFrom;
using scion::api::Socket;
using scion::api::SocketAddress;
using scion::api::SocketType;
using scion::api::Topology;

namespace
{

// Receives a packet on the address and answers it with an SCMP error. Returns false on failure.
bool reply_with_scmp_error(const Network &network, const SocketAddress &address)
{
	// The path of the packet, to answer over it
	auto path = Path::create();
	if (!path) {
		std::printf("ERROR: Path creation failed with error code: %d\n", std::to_underlying(path.error()));
		return false;
	}

	std::optional<ReceivedFrom> received;
	{
		// The UDP socket is closed at the end of the block, so that the SCMP socket can be bound to its address
		auto socket = Socket::open(network, AddressFamily::Ipv4);
		if (!socket) {
			std::printf("ERROR: Socket setup failed with error code: %d\n", std::to_underlying(socket.error()));
			return false;
		}

		if (auto bound = socket->bind(address); !bound) {
			std::printf("ERROR: Socket bind failed with error code: %d\n", std::to_underlying(bound.error()));
			return false;
		}

		std::array<std::byte, 200> rx_buf{};
		auto from = socket->receive_from(std::span(rx_buf).first(rx_buf.size() - 1), *path);
		if (!from) {
			std::printf("ERROR: Receive failed with error code: %d\n", std::to_underlying(from.error()));
			return false;
		}
		received = *from;
	}

	auto scmp_socket = Socket::open(network, AddressFamily::Ipv4, SocketType::Raw, Protocol::Scmp);
	if (!scmp_socket) {
		std::printf("ERROR: SCMP socket setup failed with error code: %d\n", std::to_underlying(scmp_socket.error()));
		return false;
	}

	if (auto bound = scmp_socket->bind(address); !bound) {
		std::printf("ERROR: SCMP socket bind failed with error code: %d\n", std::to_underlying(bound.error()));
		return false;
	}

	// Destination Unreachable (type 1) with Code 4 (Port unreachable), no checksum and no quoted packet
	const std::array<std::byte, 8> scmp_data{ std::byte{ 1 }, std::byte{ 4 } };

	if (auto reversed = path->reverse(); !reversed) {
		std::printf("ERROR: Reversing path failed with error code: %d\n", std::to_underlying(reversed.error()));
		return false;
	}

	if (auto sent = scmp_socket->send_to(scmp_data, received->address, received->ia, *path); !sent) {
		std::printf("ERROR: Send failed with error code: %d\n", std::to_underlying(sent.error()));
		return false;
	}

	std::printf("Replied with SCMP error\n");
	return true;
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

	auto src_addr = SocketAddress::parse("127.0.0.100", 31002);
	if (!src_addr) {
		std::printf("ERROR: Invalid source address with error code: %d\n", std::to_underlying(src_addr.error()));
		return EXIT_FAILURE;
	}

	// Answers packets until something fails
	while (reply_with_scmp_error(*network, *src_addr)) {
	}

	return EXIT_FAILURE;
}
