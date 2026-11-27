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
#include <cstdio>
#include <cstdlib>
#include <span>
#include <utility>
#include <variant>

#include <scion/scion.hpp>

using scion::api::AddressFamily;
using scion::api::Error;
using scion::api::Ia;
using scion::api::Network;
using scion::api::ScmpError;
using scion::api::Socket;
using scion::api::SocketAddress;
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

} // namespace

int main()
{
	using namespace std::chrono_literals;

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

	// The SCMP error generator in the local AS
	auto dst_addr = SocketAddress::parse("127.0.0.100", 31002);
	if (!dst_addr) {
		std::printf("ERROR: Invalid destination address with error code: %d\n", std::to_underlying(dst_addr.error()));
		return EXIT_FAILURE;
	}
	const Ia dst_ia = network->local_ia();

	auto socket = Socket::open(*network, AddressFamily::Ipv4);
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

	// The answer is an SCMP error, which goes to the handler, so nothing is received until the timeout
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
