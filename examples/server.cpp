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
using scion::api::Path;
using scion::api::Socket;
using scion::api::SocketAddress;

int main()
{
	// A socket without network: it answers each packet over the path the packet came with
	auto socket = Socket::open(AddressFamily::Ipv4);
	if (!socket) {
		std::printf("ERROR: Socket setup failed with error code: %d", std::to_underlying(socket.error()));
		return EXIT_FAILURE;
	}

	if (auto bound = socket->bind(SocketAddress::any(AddressFamily::Ipv4, 31001)); !bound) {
		std::printf("ERROR: Failed to bind with error code: %d\n", std::to_underlying(bound.error()));
		return EXIT_FAILURE;
	}

	// The path of every packet is stored in the same path, so receiving does not allocate memory
	auto path = Path::create();
	if (!path) {
		std::printf("ERROR: Path creation failed with error code: %d\n", std::to_underlying(path.error()));
		return EXIT_FAILURE;
	}

	while (true) {
		std::array<char, 200> rx_buf{};

		auto received = socket->receive_from(std::as_writable_bytes(std::span(rx_buf).first(rx_buf.size() - 1)), *path);
		if (!received) {
			std::printf("ERROR: Receive failed with error code: %d\n", std::to_underlying(received.error()));
			continue;
		}
		const auto data = std::as_bytes(std::span(rx_buf).first(received->size));
		rx_buf[received->size] = '\0';
		std::printf("[Received %zu bytes]: \"%s\"\n", received->size, rx_buf.data());

		if (auto reversed = path->reverse(); !reversed) {
			std::printf("ERROR: reverse failed with error code: %d\n", std::to_underlying(reversed.error()));
			continue;
		}

		auto sent = socket->send_to(data, received->address, received->ia, *path);
		if (!sent) {
			std::printf("ERROR: Send failed with error code: %d\n", std::to_underlying(sent.error()));
			continue;
		}
		std::printf("[Sent %zu bytes]: \"%s\"\n", *sent, rx_buf.data());
	}
}
