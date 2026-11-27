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
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <span>
#include <thread>
#include <utility>

#include <scion/scion.hpp>

using scion::api::AddressFamily;
using scion::api::Ia;
using scion::api::Network;
using scion::api::Socket;
using scion::api::SocketAddress;
using scion::api::Timestamp;
using scion::api::TimestampLevel;
using scion::api::Topology;

namespace
{

const char *level_name(TimestampLevel level)
{
	switch (level) {
	case TimestampLevel::User:
		return "user space";
	case TimestampLevel::Kernel:
		return "kernel";
	case TimestampLevel::Hardware:
		return "hardware";
	}

	return "unknown";
}

void print_timestamp(const char *name, const Timestamp &timestamp)
{
	const auto seconds = std::chrono::floor<std::chrono::seconds>(timestamp.time);
	const auto nanoseconds = timestamp.time - seconds;
	std::printf("%s timestamp: %lld.%09lld s (%s)\n", name, static_cast<long long>(seconds.count()),
		static_cast<long long>(nanoseconds.count()), level_name(timestamp.level));
}

} // namespace

int main(int argc, char *argv[])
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

	// The program sends a packet to itself, so no server is needed. The packet stays in the local AS.
	auto addr = SocketAddress::parse("127.0.0.100", 31000);
	if (!addr) {
		std::printf("ERROR: Invalid address with error code: %d\n", std::to_underlying(addr.error()));
		return EXIT_FAILURE;
	}
	const Ia ia = network->local_ia();

	auto socket = Socket::open(*network, AddressFamily::Ipv4);
	if (!socket) {
		std::printf("ERROR: Socket setup failed with error code: %d\n", std::to_underlying(socket.error()));
		return EXIT_FAILURE;
	}

	if (auto bound = socket->bind(*addr); !bound) {
		std::printf("ERROR: Socket bind failed with error code: %d\n", std::to_underlying(bound.error()));
		return EXIT_FAILURE;
	}

	// ### Timestamps ###
	// Hardware timestamps need a network card that supports them and are enabled for its interface. Run the example
	// with the name of the interface, for example "eth0", and with the privilege to administer the network.
	bool is_hardware_enabled = false;
	if (argc > 1) {
		auto enabled = scion::api::set_hardware_timestamping(argv[1], true);
		if (enabled) {
			is_hardware_enabled = true;
		} else {
			std::printf("WARNING: Hardware timestamping of %s failed with error code: %d (%s)\n", argv[1],
				std::to_underlying(enabled.error()), scion::api::error_message(enabled.error()));
		}
	}

	// The kernel timestamps the packets of the socket if it is asked for, on Linux. Otherwise, the timestamps are taken
	// in user space.
	const TimestampLevel level = is_hardware_enabled ? TimestampLevel::Hardware : TimestampLevel::Kernel;
	if (auto set = socket->set_timestamp_level(level); !set) {
		std::printf("WARNING: Timestamping of the socket failed with error code: %d (%s)\n",
			std::to_underlying(set.error()), scion::api::error_message(set.error()));
	}

	// The kernel enables the timestamps of received packets in the background when the first socket asks for them.
	// A packet that arrives right away may not have one.
	std::this_thread::sleep_for(50ms);
	std::printf("Hardware timestamps are %s.\n\n", is_hardware_enabled ? "enabled" : "not enabled");

	// ### Send and Receive ###
	// The kernel timestamps the sent packet on its own, so send_to() is enough. The timestamp is not part of the
	// message.
	const char tx_buf[] = "Hello, Scion! (from Linux)";
	auto sent = socket->send_to(scion::api::as_bytes(tx_buf), *addr, ia);
	if (!sent) {
		std::printf("ERROR: Send failed with error code: %d\n", std::to_underlying(sent.error()));
		return EXIT_FAILURE;
	}
	std::printf("[Sent %zu bytes]: \"%s\"\n", *sent, tx_buf);

	// The timestamp of a received packet comes with the packet, so the packet is received with receive_timestamped().
	// It is the best timestamp the kernel provided. If it provided none, the level says that the time was taken in user
	// space.
	std::array<char, 200> rx_buf{};
	auto received = socket->receive_timestamped(std::as_writable_bytes(std::span(rx_buf).first(rx_buf.size() - 1)));
	if (!received) {
		std::printf("ERROR: Receive failed with error code: %d\n", std::to_underlying(received.error()));
		return EXIT_FAILURE;
	}
	rx_buf[received->size] = '\0';
	std::printf("[Received %zu bytes]: \"%s\"\n\n", received->size, rx_buf.data());

	// ### Get the timestamps ###
	// The kernel keeps the timestamp of the sent packet on the socket until it is read here. The best timestamp the
	// kernel provided is returned. If it provided none, the level says that the time was taken in user space.
	auto tx_timestamp = socket->transmit_timestamp(1000ms);
	if (!tx_timestamp) {
		std::printf("ERROR: Getting the transmit timestamp failed with error code: %d\n",
			std::to_underlying(tx_timestamp.error()));
		return EXIT_FAILURE;
	}
	print_timestamp("Transmit", *tx_timestamp);

	const Timestamp &rx_timestamp = received->timestamp;
	print_timestamp("Receive ", rx_timestamp);

	// Two timestamps can only be compared if they were taken with the same clock. The clock of the hardware is not
	// related to the system time, but its timestamps of the same network card can be compared with each other.
	if (tx_timestamp->level == rx_timestamp.level) {
		const std::chrono::duration<double, std::micro> elapsed = rx_timestamp.time - tx_timestamp->time;
		std::printf("\nThe packet took %.1f us (%s timestamps).\n", elapsed.count(), level_name(tx_timestamp->level));
	} else {
		std::printf("\nThe timestamps are of different clocks and cannot be compared.\n");
	}

	std::printf("\nDone.\n");

	return EXIT_SUCCESS;
}
