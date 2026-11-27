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

// Tests of the C++ API of scion_quic (scion/quic.hpp) against the in-process server of quic_test_server.cpp, over
// SCION in the local AS (loopback).

#include <array>
#include <chrono>
#include <cstddef>
#include <ctime>
#include <span>
#include <string>
#include <string_view>
#include <utility>

#include <scion/quic.hpp>
#include <scion/scion.hpp>

#include "api/access.hpp"
#include "quic_test_server.hpp"
#include "testing.hpp"

namespace api = scion::api;
using namespace std::chrono_literals;

namespace
{

constexpr auto kTimeout = 5s;

api::Network make_network()
{
	auto topology = api::Topology::from_file(test_topology_path("minimal.json"));
	REQUIRE(topology.has_value());
	auto network = api::Network::create(std::move(*topology));
	REQUIRE(network.has_value());
	return std::move(*network);
}

void start_server(QuicTestServer &server, const api::Network &network)
{
	// The server of the tests uses the C API
	server.start(const_cast<struct ::scion_network *>(&api::detail::Access::native(network)));
}

api::SocketAddress server_address(const QuicTestServer &server)
{
	auto address = api::SocketAddress::from_native(
		reinterpret_cast<const sockaddr *>(&server.addr), sizeof(server.addr));
	REQUIRE(address.has_value());
	return *address;
}

api::quic::Config test_config()
{
	api::quic::Config config;
	config.alpn = kQuicTestAlpn;
	config.local_address = *api::SocketAddress::parse("127.0.0.1", 0);
	return config;
}

// Processes the connection until it is established, returns the result of the last wait.
api::Result<void> wait_established(api::quic::Connection &conn)
{
	const auto start = std::chrono::steady_clock::now();
	while (!conn.is_established()) {
		auto result = conn.wait(50ms);
		if (!result) {
			return result;
		}
		REQUIRE(std::chrono::steady_clock::now() - start < kTimeout);
	}
	return {};
}

// Reads the stream until the server finished it.
std::string read_all(api::quic::Connection &conn)
{
	std::string data;
	std::array<std::byte, 64> buffer{};
	const auto start = std::chrono::steady_clock::now();
	for (;;) {
		auto n = conn.read(buffer);
		if (n && *n > 0) {
			data.append(reinterpret_cast<const char *>(buffer.data()), *n);
			continue;
		}
		if (n) {
			return data;
		}
		REQUIRE(n.error() == api::Error::WouldBlock);
		REQUIRE(conn.wait(50ms).has_value());
		REQUIRE(std::chrono::steady_clock::now() - start < kTimeout);
	}
}

} // namespace

TEST_CASE("quic_api: connect_rejects_invalid_arguments")
{
	const api::Network network = make_network();
	const auto address = *api::SocketAddress::parse("127.0.0.1", 31000);

	api::quic::Config config = test_config();
	config.alpn.clear();
	CHECK(api::quic::Connection::connect(network, address, network.local_ia(), config).error() == api::Error::Generic);
	CHECK(api::quic::Connection::connect(network, api::SocketAddress(), network.local_ia(), test_config()).error()
		  == api::Error::Generic);

	config = test_config();
	config.ca_pem = "not a certificate";
	CHECK(api::quic::Connection::connect(network, address, network.local_ia(), config).error()
		  == api::Error::TlsSetupFail);
}

TEST_CASE("quic_api: round_trip")
{
	const api::Network network = make_network();
	QuicTestServer server;
	server.mode = QuicTestMode::Echo;
	start_server(server, network);

	int policy_calls = 0;
	api::quic::Config config = test_config();
	config.policy = [&policy_calls](api::PathCollection &) { policy_calls++; };
	auto conn = api::quic::Connection::connect(network, server_address(server), network.local_ia(), config);
	REQUIRE(conn.has_value());
	CHECK(policy_calls == 1);
	CHECK(conn->native_handle() >= 0);

	// Before the handshake: nothing to read, writes are queued
	CHECK_FALSE(conn->is_established());
	std::array<std::byte, 16> buffer{};
	CHECK(conn->read(buffer).error() == api::Error::WouldBlock);
	CHECK(conn->write(api::as_bytes("hello ")) == 6U);
	CHECK(conn->write(api::as_bytes("QUIC")) == 4U);
	CHECK(conn->shutdown().has_value());
	CHECK(conn->write(api::as_bytes("late")).error() == api::Error::Generic); // after the FIN

	// The connection can be moved
	api::quic::Connection moved = std::move(*conn);
	CHECK(wait_established(moved).has_value());
	CHECK(moved.process().has_value());
	CHECK(read_all(moved) == "echo: hello QUIC");
	CHECK(moved.read(buffer) == 0U); // end of stream, again

	server.stop_server();
	CHECK(server.handshake_done);
	CHECK(server.received_fin);
	CHECK(std::string_view(reinterpret_cast<const char *>(server.received.data()), server.received.size())
		  == "hello QUIC");
}

TEST_CASE("quic_api: verifies_the_server")
{
	const api::Network network = make_network();
	QuicTestServer server;
	server.mode = QuicTestMode::Echo;
	start_server(server, network);

	api::quic::Config config = test_config();
	config.ca_pem = quic_test_read_file("ca.pem");
	REQUIRE_FALSE(config.ca_pem.empty());
	config.server_name = kQuicTestServerName;
	auto conn = api::quic::Connection::connect(network, server_address(server), network.local_ia(), config);
	REQUIRE(conn.has_value());
	CHECK(conn->write(api::as_bytes("verified")) == 8U);
	CHECK(conn->shutdown().has_value());
	CHECK(wait_established(*conn).has_value());
	CHECK(read_all(*conn) == "echo: verified");

	server.stop_server();
}

TEST_CASE("quic_api: rejects_a_wrong_server_name")
{
	const api::Network network = make_network();
	QuicTestServer server;
	server.mode = QuicTestMode::Echo;
	start_server(server, network);

	api::quic::Config config = test_config();
	config.ca_pem = quic_test_read_file("ca.pem");
	config.server_name = "other.test";
	auto conn = api::quic::Connection::connect(network, server_address(server), network.local_ia(), config);
	REQUIRE(conn.has_value());
	CHECK(wait_established(*conn).error() == api::Error::QuicHandshakeFail);
	CHECK_FALSE(conn->is_established());
	CHECK(conn->process().error() == api::Error::QuicHandshakeFail);
	CHECK(conn->timeout() == 0ms);

	server.stop_server();
}
