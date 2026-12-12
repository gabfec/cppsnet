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
#include <chrono>
#include <cinttypes>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <span>
#include <string_view>
#include <utility>
#include <variant>

#include <scion/scion.hpp>

using scion::api::AddressFamily;
using scion::api::Error;
using scion::api::Ia;
using scion::api::Network;
using scion::api::Path;
using scion::api::Protocol;
using scion::api::ScmpError;
using scion::api::Socket;
using scion::api::SocketAddress;
using scion::api::SocketType;
using scion::api::Topology;

namespace
{

// Calls the lambda that takes the type of the information of an SCMP error, see std::visit()
template <class... Lambdas> struct Overloaded : Lambdas... {
	using Lambdas::operator()...;
};

void handle_scmp_error(const ScmpError &error)
{
	std::printf("SCMP error message received (type: %d, code: %u)\n", std::to_underlying(error.type), error.code);

	std::visit(Overloaded{
				   [](std::monostate) {
					   // A destination unreachable error has no further information
				   },
				   [](const ScmpError::PacketTooBig &info) { std::printf("  MTU: %u\n", info.mtu); },
				   [](const ScmpError::ParameterProblem &info) { std::printf("  Pointer: %u\n", info.pointer); },
				   [](const ScmpError::ExternalInterfaceDown &info) {
					   std::printf(
						   "  Originator: %s\n  Interface: %" PRIu64 "\n", info.ia.to_string().c_str(), info.interface);
				   },
				   [](const ScmpError::InternalConnectivityDown &info) {
					   std::printf("  Originator: %s\n  Ingress interface: %" PRIu64 "\n", info.ia.to_string().c_str(),
						   info.ingress_interface);
					   std::printf("  Egress interface: %" PRIu64 "\n", info.egress_interface);
				   },
			   },
		error.info);

	std::printf("  Quoted packet: %zu bytes\n", error.packet.size());
}

// The client: sends a packet to the server, which answers with an SCMP error instead of a packet
int catch_scmp_error(const Network &network, const SocketAddress &server_addr, Ia server_ia)
{
	using namespace std::chrono_literals;

	auto socket = Socket::open(network, AddressFamily::Ipv4);
	if (!socket) {
		std::printf("ERROR: Socket setup failed with error code: %d\n", std::to_underlying(socket.error()));
		return EXIT_FAILURE;
	}

	bool received_scmp = false;
	socket->set_scmp_error_handler([&received_scmp](const ScmpError &error) {
		handle_scmp_error(error);
		received_scmp = true;
	});

	if (auto set = socket->set_receive_timeout(3s); !set) {
		std::printf("ERROR: Setting SO_RCVTIMEO failed with error code: %d\n", std::to_underlying(set.error()));
		return EXIT_FAILURE;
	}

	if (auto connected = socket->connect(server_addr, server_ia); !connected) {
		std::printf("ERROR: Socket connect failed with error code: %d\n", std::to_underlying(connected.error()));
		return EXIT_FAILURE;
	}

	const char tx_buf[] = "Hello, Scion! (from Linux)";
	auto sent = socket->send(scion::api::as_bytes(tx_buf));
	if (!sent) {
		std::printf("ERROR: Send failed with error code: %d\n", std::to_underlying(sent.error()));
		return EXIT_FAILURE;
	}

	std::printf("[Sent %zu bytes]: \"%s\"\n", *sent, tx_buf);

	// No packet arrives, but the receive hands the SCMP error to the handler
	std::array<std::byte, 200> rx_buf{};
	auto received = socket->receive(std::span(rx_buf).first(rx_buf.size() - 1));
	if (received || received.error() != Error::WouldBlock) {
		const int code = received ? static_cast<int>(*received) : std::to_underlying(received.error());
		std::printf("ERROR: Receive failed with error code: %d\n", code);
		return EXIT_FAILURE;
	}

	if (!received_scmp) {
		std::printf("ERROR: Did not receive SCMP error message: %d\n", std::to_underlying(received.error()));
		return EXIT_FAILURE;
	}

	std::printf("\nDone.\n");
	return EXIT_SUCCESS;
}

// The server: answers every packet with an SCMP error, from the host the packet was sent to
int reply_with_scmp_errors(const Network &network, const SocketAddress &server_addr)
{
	// The UDP socket receives the packets, and the SCMP socket answers them
	auto udp_socket = Socket::open(network, AddressFamily::Ipv4);
	if (!udp_socket) {
		std::printf("ERROR: Socket setup failed with error code: %d\n", std::to_underlying(udp_socket.error()));
		return EXIT_FAILURE;
	}

	if (auto bound = udp_socket->bind(server_addr); !bound) {
		std::printf("ERROR: Socket bind failed with error code: %d\n", std::to_underlying(bound.error()));
		return EXIT_FAILURE;
	}

	auto scmp_socket = Socket::open(network, AddressFamily::Ipv4, SocketType::Raw, Protocol::Scmp);
	if (!scmp_socket) {
		std::printf("ERROR: SCMP socket setup failed with error code: %d\n", std::to_underlying(scmp_socket.error()));
		return EXIT_FAILURE;
	}

	// SCMP has no ports, so the SCMP socket takes any free port of the server's host
	auto scmp_addr = SocketAddress::parse("127.0.0.100", 0);
	if (!scmp_addr) {
		std::printf("ERROR: Invalid SCMP address with error code: %d\n", std::to_underlying(scmp_addr.error()));
		return EXIT_FAILURE;
	}
	if (auto bound = scmp_socket->bind(*scmp_addr); !bound) {
		std::printf("ERROR: SCMP socket bind failed with error code: %d\n", std::to_underlying(bound.error()));
		return EXIT_FAILURE;
	}

	// The path of each packet, which the receive overwrites
	auto path = Path::create();
	if (!path) {
		std::printf("ERROR: Path creation failed with error code: %d\n", std::to_underlying(path.error()));
		return EXIT_FAILURE;
	}

	for (;;) {
		std::array<std::byte, 200> rx_buf{};
		auto from = udp_socket->receive_from(std::span(rx_buf).first(rx_buf.size() - 1), *path);
		if (!from) {
			std::printf("ERROR: Receive failed with error code: %d\n", std::to_underlying(from.error()));
			return EXIT_FAILURE;
		}

		// The SCMP error goes back over the path of the packet
		if (auto reversed = path->reverse(); !reversed) {
			std::printf("ERROR: Reversing path failed with error code: %d\n", std::to_underlying(reversed.error()));
			return EXIT_FAILURE;
		}

		// Destination Unreachable (type 1) with Code 4 (Port unreachable), no checksum and no quoted packet
		const std::array<std::byte, 8> scmp_data{ std::byte{ 1 }, std::byte{ 4 } };
		if (auto sent = scmp_socket->send_to(scmp_data, from->address, from->ia, *path); !sent) {
			std::printf("ERROR: Send failed with error code: %d\n", std::to_underlying(sent.error()));
			return EXIT_FAILURE;
		}

		std::printf("Replied with SCMP error\n");
	}
}

} // namespace

// Run with --server to answer packets with SCMP errors, then without it in another terminal to catch one.
int main(int argc, char *argv[])
{
	const bool server = argc > 1 && std::string_view(argv[1]) == "--server";
	if (argc > 2 || (argc == 2 && !server)) {
		std::printf("Usage: %s [--server]\n", argv[0]);
		return EXIT_FAILURE;
	}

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

	// The server's address, in the local AS
	auto server_addr = SocketAddress::parse("127.0.0.100", 31002);
	if (!server_addr) {
		std::printf("ERROR: Invalid server address with error code: %d\n", std::to_underlying(server_addr.error()));
		return EXIT_FAILURE;
	}

	if (server) {
		return reply_with_scmp_errors(*network, *server_addr);
	}
	return catch_scmp_error(*network, *server_addr, network->local_ia());
}
