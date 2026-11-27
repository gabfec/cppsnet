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
// (scripts/run-quic-server.sh), which answers "gotcha: <message>".

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <unistd.h>
#include <utility>

#include <scion/quic.hpp>
#include <scion/scion.hpp>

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
constexpr const char *kTopologyPath = "../topology/topology.json";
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

// Connects to the server (kRemoteAs, kRemoteHost, kRemotePort), sends kMessage, finishes the stream and prints the
// answer. The ALPN is set to kAlpn, the rest of the configuration (CA, server name, local address, debug) is used as
// given.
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

std::optional<std::string> read_file(const char *path)
{
	const std::unique_ptr<std::FILE, int (*)(std::FILE *)> file(std::fopen(path, "rb"), &std::fclose);
	if (file == nullptr) {
		return std::nullopt;
	}

	std::string data;
	std::array<char, 4096> chunk;
	std::size_t len;
	while ((len = std::fread(chunk.data(), 1, chunk.size(), file.get())) > 0) {
		data.append(chunk.data(), len);
	}
	if (std::ferror(file.get()) != 0) {
		return std::nullopt;
	}
	return data;
}

} // namespace

int main(int argc, char **argv)
{
	std::string topology_path = kTopologyPath;
	Config config;
	int opt;

	while ((opt = getopt(argc, argv, "t:c:s:d")) != -1) {
		switch (opt) {
		case 't': // topology.json of the local AS
			topology_path = optarg;
			break;
		case 'c': { // verify the server with these CA certificates (PEM)
			auto ca = read_file(optarg);
			if (!ca) {
				std::fprintf(stderr, "could not read %s\n", optarg);
				return EXIT_FAILURE;
			}
			config.ca_pem = std::move(*ca);
			break;
		}
		case 's': // server name (SNI), checked against the certificate with -c
			config.server_name = optarg;
			break;
		case 'd': // QUIC packet log
			config.debug = true;
			break;
		default:
			std::fprintf(stderr, "Usage: %s [-t topology.json] [-c ca.pem] [-s server_name] [-d]\n", argv[0]);
			return EXIT_FAILURE;
		}
	}

	return simple_quic_client(topology_path, std::move(config)) ? EXIT_SUCCESS : EXIT_FAILURE;
}
