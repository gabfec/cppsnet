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

// A QUIC client over SCION with the C++ API of the scion_quic library: sends a message on a bidirectional stream,
// finishes the stream and prints the answer of the server. By default it talks to the helloquic server of scion-apps
// (scripts/run-quic-server.sh), which answers "gotcha: <message>". The client is simple_quic_client(), which the
// program of simple_quic_client_main.cpp and the ESP32 example (esp32/main/main.cpp) call.

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <optional>
#include <span>
#include <string>
#include <utility>

#include <scion/quic.hpp>
#include <scion/scion.hpp>

#include "simple_quic_client.hpp"

using scion::api::Error;
using scion::api::Ia;
using scion::api::Network;
using scion::api::Result;
using scion::api::SocketAddress;
using scion::api::Topology;
using scion::api::quic::Config;
using scion::api::quic::Connection;

namespace
{

using namespace std::chrono_literals;

constexpr const char *kRemoteAs = "2-ff00:0:222";
constexpr const char *kRemoteHost = "fd00:f00d:cafe::7f00:55";
constexpr std::uint16_t kRemotePort = 31003;
constexpr const char *kAlpn = "hello-quic";
constexpr const char *kMessage = "Hello QUIC";
constexpr auto kTimeout = 10000ms;

using Clock = std::chrono::steady_clock;

// The milliseconds since a time
unsigned long long elapsed_ms(Clock::time_point start)
{
	return static_cast<unsigned long long>(
		std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - start).count());
}

Result<Network> create_network(const std::string &topology_path)
{
	auto topology = Topology::from_file(topology_path);
	if (!topology) {
		return std::unexpected(topology.error());
	}
	return Network::create(std::move(*topology));
}

// Opens a SCION socket, connects it and runs the QUIC handshake (the connection owns the socket).
Result<Connection> connect(const Network &network, const char *remote_host, std::uint16_t remote_port,
	const char *remote_ia, const Config &config)
{
	auto ia = Ia::parse(remote_ia);
	if (!ia) {
		return std::unexpected(ia.error());
	}

	auto addr = SocketAddress::parse(remote_host, remote_port);
	if (!addr) {
		return std::unexpected(addr.error());
	}

	return Connection::connect(network, *addr, *ia, config);
}

// Connects to the server, queues the message and finishes the stream. The message is sent as soon as the handshake is
// done.
std::optional<Connection> start(const Network &network, const Config &config)
{
	auto conn = connect(network, kRemoteHost, kRemotePort, kRemoteAs, config);
	if (!conn) {
		std::printf("connect: could not connect (code: %d)\n", std::to_underlying(conn.error()));
		return std::nullopt;
	}

	if (auto written = conn->write(scion::api::as_bytes(kMessage)); !written) {
		std::printf("Connection::write: could not write (code: %d)\n", std::to_underlying(written.error()));
		return std::nullopt;
	}

	if (auto finished = conn->shutdown(); !finished) {
		std::printf(
			"Connection::shutdown: could not finish the stream (code: %d)\n", std::to_underlying(finished.error()));
		return std::nullopt;
	}

	return std::move(*conn);
}

// Reads the answer of the server until it finishes the stream.
bool read_answer(Connection &conn, Clock::time_point start)
{
	std::array<char, 512> buf{};
	std::size_t len = 0;
	bool established = false;

	for (;;) {
		if (auto processed = conn.wait(100ms); !processed && processed.error() != Error::QuicClosed) {
			std::printf("Connection::wait: connection failed (code: %d)\n", std::to_underlying(processed.error()));
			return false;
		}

		if (!established && conn.is_established()) {
			established = true;
			std::printf("QUIC handshake done (%llu ms), sent \"%s\"\n", elapsed_ms(start), kMessage);
		}

		auto nread = conn.read(std::as_writable_bytes(std::span(buf).subspan(len, buf.size() - 1 - len)));
		if (nread && *nread > 0) {
			len += *nread;
			continue;
		}

		// The server finished the stream, or the buffer is full
		if (nread || len == buf.size() - 1) {
			break;
		}

		if (nread.error() != Error::WouldBlock) {
			std::printf("Connection::read: could not read (code: %d)\n", std::to_underlying(nread.error()));
			return false;
		}

		if (Clock::now() - start > kTimeout) {
			std::printf("ERROR: no answer after %lld ms\n", static_cast<long long>(kTimeout.count()));
			return false;
		}
	}

	buf[len] = '\0';
	std::printf("received \"%s\" (%llu ms)\n", buf.data(), elapsed_ms(start));

	return true;
}

} // namespace

bool simple_quic_client(const std::string &topology_path, Config config)
{
	auto network = create_network(topology_path);
	if (!network) {
		std::printf("create_network: could not create network (code: %d)\n", std::to_underlying(network.error()));
		return false;
	}

	config.alpn = kAlpn;
	const Clock::time_point start = Clock::now();
	std::optional<Connection> conn = ::start(*network, config);
	if (!conn) {
		return false;
	}

	return read_answer(*conn, start);
}
