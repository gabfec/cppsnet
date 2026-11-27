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

// Tests of scion_quic against the in-process server of quic_test_server.cpp, over SCION in the local AS (loopback),
// ported from tests/unit/quic/test_quic.c of csnet.

#include <arpa/inet.h>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <string>
#include <vector>

#include "data_plane/socket_fixture.hpp"
#include "quic_test_server.hpp"
#include "scion/scion.h"
#include "scion/scion_quic.h"
#include "testing.hpp"

namespace {

constexpr std::uint64_t kTimeoutMs = 5000;

std::uint64_t now_ms()
{
	timespec tp;
	clock_gettime(CLOCK_MONOTONIC, &tp);
	return static_cast<std::uint64_t>(tp.tv_sec) * 1000 + static_cast<std::uint64_t>(tp.tv_nsec) / 1000000;
}

scion_quic_config config_with_alpn(const char *alpn)
{
	scion_quic_config config{};
	config.alpn = alpn;
	return config;
}

scion_quic_conn *connect_to(SocketFixture &fixture, QuicTestServer &server, const scion_quic_config &config)
{
	scion_quic_conn *conn = nullptr;
	REQUIRE(scion_quic_connect(&conn, &fixture.network, reinterpret_cast<const sockaddr *>(&server.addr),
				sizeof(server.addr), fixture.local_ia(), &config)
			== 0);
	REQUIRE(conn != nullptr);
	return conn;
}

// Processes the connection until it is established; returns the error if it fails.
int wait_established(scion_quic_conn *conn)
{
	const std::uint64_t start = now_ms();
	while (!scion_quic_is_established(conn)) {
		const int ret = scion_quic_wait(conn, 50);
		if (ret != 0) {
			return ret;
		}
		REQUIRE(now_ms() - start < kTimeoutMs);
	}
	return 0;
}

// Reads the stream until the server finished it, reading at most chunk bytes at a time.
std::size_t read_all(scion_quic_conn *conn, std::uint8_t *buf, std::size_t cap, std::size_t chunk)
{
	std::size_t len = 0;
	const std::uint64_t start = now_ms();
	for (;;) {
		const std::size_t want = std::min(cap - len, chunk);
		const ssize_t n = scion_quic_read(conn, buf + len, want);
		if (n > 0) {
			len += static_cast<std::size_t>(n);
			continue;
		}
		if (n == 0) {
			return len;
		}
		REQUIRE(n == SCION_ERR_WOULD_BLOCK);
		REQUIRE(scion_quic_wait(conn, 50) == 0);
		REQUIRE(now_ms() - start < kTimeoutMs);
	}
}

scion_quic_config verifying_config(const char *ca_file, const char *server_name, std::string &ca)
{
	ca = quic_test_read_file(ca_file);
	REQUIRE_FALSE(ca.empty());
	scion_quic_config config{};
	config.alpn = kQuicTestAlpn;
	config.server_name = server_name;
	config.ca_pem = ca.c_str();
	config.ca_pem_len = ca.size();
	return config;
}

void expect_handshake_failure(SocketFixture &fixture, const scion_quic_config &config)
{
	QuicTestServer server;
	server.mode = QuicTestMode::Echo;
	server.start(&fixture.network);

	scion_quic_conn *conn = connect_to(fixture, server, config);
	CHECK(scion_quic_write(conn, "secret", 6) == 6);
	CHECK(wait_established(conn) == SCION_ERR_QUIC_HANDSHAKE_FAIL);
	CHECK_FALSE(scion_quic_is_established(conn));
	std::uint8_t buf[16];
	CHECK(scion_quic_read(conn, buf, sizeof(buf)) == SCION_ERR_QUIC_HANDSHAKE_FAIL);
	CHECK(scion_quic_write(conn, "more", 4) == SCION_ERR_QUIC_HANDSHAKE_FAIL);
	CHECK(scion_quic_process(conn) == SCION_ERR_QUIC_HANDSHAKE_FAIL);

	scion_quic_close(conn);
	server.stop_server();
	CHECK(server.received.empty()); // no application data reached the server
}

} // namespace

TEST_CASE_FIXTURE(SocketFixture, "quic: connect_rejects_invalid_arguments")
{
	sockaddr_in addr = loopback_addr(30001);
	scion_quic_conn *conn = nullptr;
	const scion_quic_config config = config_with_alpn(kQuicTestAlpn);
	const scion_ia ia = local_ia();
	const auto *sa = reinterpret_cast<const sockaddr *>(&addr);

	CHECK(scion_quic_connect(&conn, &network, sa, sizeof(addr), ia, nullptr) == SCION_ERR_GENERIC);
	const scion_quic_config no_alpn{};
	CHECK(scion_quic_connect(&conn, &network, sa, sizeof(addr), ia, &no_alpn) == SCION_ERR_GENERIC);
	CHECK(scion_quic_connect(&conn, nullptr, sa, sizeof(addr), ia, &config) == SCION_ERR_GENERIC);
	CHECK(scion_quic_connect(&conn, &network, sa, sizeof(sockaddr_storage) + 1, ia, &config) == SCION_ERR_GENERIC);
	CHECK(conn == nullptr);
}

TEST_CASE_FIXTURE(SocketFixture, "quic: rejects_invalid_tls_settings")
{
	sockaddr_in addr = loopback_addr(30001);
	scion_quic_conn *conn = nullptr;
	const scion_ia ia = local_ia();
	const auto *sa = reinterpret_cast<const sockaddr *>(&addr);

	const std::string long_alpn(299, 'a');
	scion_quic_config config = config_with_alpn(long_alpn.c_str());
	CHECK(scion_quic_connect(&conn, &network, sa, sizeof(addr), ia, &config) == SCION_ERR_TLS_SETUP_FAIL);

	const char garbage[] = "-----BEGIN CERTIFICATE-----\nnot a certificate\n-----END CERTIFICATE-----\n";
	config = config_with_alpn(kQuicTestAlpn);
	config.ca_pem = garbage;
	config.ca_pem_len = sizeof(garbage) - 1;
	CHECK(scion_quic_connect(&conn, &network, sa, sizeof(addr), ia, &config) == SCION_ERR_TLS_SETUP_FAIL);
	CHECK(conn == nullptr);

	scion_quic_close(nullptr); // no-op
}

TEST_CASE_FIXTURE(SocketFixture, "quic: round_trip")
{
	QuicTestServer server;
	server.mode = QuicTestMode::Echo;
	server.start(&network);

	scion_quic_conn *conn = connect_to(*this, server, config_with_alpn(kQuicTestAlpn));

	// Before the handshake: nothing to read, writes are queued.
	CHECK_FALSE(scion_quic_is_established(conn));
	std::uint8_t buf[64];
	CHECK(scion_quic_read(conn, buf, sizeof(buf)) == SCION_ERR_WOULD_BLOCK);
	CHECK(scion_quic_write(conn, "hello ", 6) == 6);
	CHECK(scion_quic_write(conn, "QUIC", 4) == 4);
	CHECK(scion_quic_shutdown(conn) == 0);
	CHECK(scion_quic_write(conn, "late", 4) == SCION_ERR_GENERIC); // after the FIN

	CHECK(wait_established(conn) == 0);
	const std::size_t len = read_all(conn, buf, sizeof(buf), sizeof(buf));
	REQUIRE(len == 16);
	CHECK(std::memcmp(buf, "echo: hello QUIC", 16) == 0);
	CHECK(scion_quic_read(conn, buf, sizeof(buf)) == 0); // end of stream, again

	scion_quic_close(conn);
	server.stop_server();
	CHECK(server.handshake_done);
	CHECK(server.received_fin);
	REQUIRE(server.received.size() == 10);
	CHECK(std::memcmp(server.received.data(), "hello QUIC", 10) == 0);
}

TEST_CASE_FIXTURE(SocketFixture, "quic: empty_streams")
{
	QuicTestServer server;
	server.mode = QuicTestMode::Empty;
	server.start(&network);

	scion_quic_conn *conn = connect_to(*this, server, config_with_alpn(kQuicTestAlpn));
	CHECK(scion_quic_shutdown(conn) == 0); // the FIN without data
	std::uint8_t buf[16];
	CHECK(read_all(conn, buf, sizeof(buf), sizeof(buf)) == 0); // the FIN of the server without data

	scion_quic_close(conn);
	server.stop_server();
	CHECK(server.received_fin);
	CHECK(server.received.empty());
}

TEST_CASE_FIXTURE(SocketFixture, "quic: receives_beyond_window")
{
	// 512 KB: 8 times the stream window and 4 times the connection window of the client, and a byte that is not sent
	std::vector<std::uint8_t> buf(512 * 1024 + 1);
	const std::size_t bulk = buf.size() - 1;
	QuicTestServer server;
	server.mode = QuicTestMode::Bulk;
	server.bulk_len = bulk;
	server.start(&network);

	scion_quic_conn *conn = connect_to(*this, server, config_with_alpn(kQuicTestAlpn));
	CHECK(scion_quic_shutdown(conn) == 0);

	// small reads: the window grows only as the client reads
	const std::size_t len = read_all(conn, buf.data(), buf.size(), 1000);
	REQUIRE(len == bulk);
	std::size_t mismatches = 0;
	for (std::size_t i = 0; i < bulk; i++) {
		mismatches += buf[i] != static_cast<std::uint8_t>(i % 251) ? 1U : 0U;
	}
	CHECK(mismatches == 0);

	scion_quic_close(conn);
	server.stop_server();
}

TEST_CASE_FIXTURE(SocketFixture, "quic: sends_beyond_server_window")
{
	// The server allows 16 KB at a time and extends the window as it receives: the client must resume.
	QuicTestServer server;
	server.mode = QuicTestMode::Echo;
	server.stream_window = 16 * 1024;
	server.start(&network);

	scion_quic_conn *conn = connect_to(*this, server, config_with_alpn(kQuicTestAlpn));
	std::vector<std::uint8_t> data(300 * 1000);
	for (std::size_t i = 0; i < data.size(); i++) {
		data[i] = static_cast<std::uint8_t>(i * 7);
	}
	CHECK(scion_quic_write(conn, data.data(), data.size()) == static_cast<ssize_t>(data.size()));
	CHECK(scion_quic_shutdown(conn) == 0);

	std::vector<std::uint8_t> echo(data.size() + 7);
	REQUIRE(read_all(conn, echo.data(), echo.size(), 4096) == data.size() + 6);
	CHECK(std::memcmp(echo.data(), "echo: ", 6) == 0);
	CHECK(std::memcmp(echo.data() + 6, data.data(), data.size()) == 0);

	scion_quic_close(conn);
	server.stop_server();
	CHECK(server.received == data);
}

TEST_CASE_FIXTURE(SocketFixture, "quic: retransmits_lost_data")
{
	// The server loses packets, so the client retransmits data it sent before the following writes
	QuicTestServer server;
	server.mode = QuicTestMode::Echo;
	server.drop_every = 5;
	server.start(&network);

	scion_quic_conn *conn = connect_to(*this, server, config_with_alpn(kQuicTestAlpn));
	REQUIRE(wait_established(conn) == 0);
	std::vector<std::uint8_t> data(100 * 1000);
	for (std::size_t i = 0; i < data.size(); i++) {
		data[i] = static_cast<std::uint8_t>(i * 13);
	}
	for (std::size_t off = 0; off < data.size(); off += 1000) {
		REQUIRE(scion_quic_write(conn, data.data() + off, 1000) == 1000);
		REQUIRE(scion_quic_wait(conn, 1) == 0);
	}
	CHECK(scion_quic_shutdown(conn) == 0);

	std::vector<std::uint8_t> echo(data.size() + 7);
	REQUIRE(read_all(conn, echo.data(), echo.size(), 4096) == data.size() + 6);
	CHECK(std::memcmp(echo.data(), "echo: ", 6) == 0);
	CHECK(std::memcmp(echo.data() + 6, data.data(), data.size()) == 0);

	scion_quic_close(conn);
	server.stop_server();
	CHECK(server.received == data);
}

TEST_CASE_FIXTURE(SocketFixture, "quic: verifies_the_server")
{
	QuicTestServer server;
	server.mode = QuicTestMode::Echo;
	server.start(&network);

	std::string ca;
	const scion_quic_config config = verifying_config("ca.pem", kQuicTestServerName, ca);
	scion_quic_conn *conn = connect_to(*this, server, config);
	CHECK(scion_quic_write(conn, "verified", 8) == 8);
	CHECK(scion_quic_shutdown(conn) == 0);
	CHECK(wait_established(conn) == 0);
	std::uint8_t buf[32];
	REQUIRE(read_all(conn, buf, sizeof(buf), sizeof(buf)) == 14);
	CHECK(std::memcmp(buf, "echo: verified", 14) == 0);

	scion_quic_close(conn);
	server.stop_server();
}

TEST_CASE_FIXTURE(SocketFixture, "quic: rejects_a_wrong_server_name")
{
	std::string ca;
	expect_handshake_failure(*this, verifying_config("ca.pem", "other.test", ca));
}

TEST_CASE_FIXTURE(SocketFixture, "quic: rejects_an_untrusted_certificate")
{
	std::string ca;
	expect_handshake_failure(*this, verifying_config("other_ca.pem", kQuicTestServerName, ca));
}

TEST_CASE_FIXTURE(SocketFixture, "quic: rejects_a_wrong_alpn")
{
	expect_handshake_failure(*this, config_with_alpn("other"));
}

TEST_CASE_FIXTURE(SocketFixture, "quic: reports_server_close")
{
	QuicTestServer server;
	server.mode = QuicTestMode::Close;
	server.start(&network);

	scion_quic_conn *conn = connect_to(*this, server, config_with_alpn(kQuicTestAlpn));
	int ret = 0;
	const std::uint64_t start = now_ms();
	while (ret == 0) {
		ret = scion_quic_wait(conn, 50);
		REQUIRE(now_ms() - start < kTimeoutMs);
	}
	CHECK(ret == SCION_ERR_QUIC_CLOSED);
	CHECK_FALSE(scion_quic_is_established(conn));
	std::uint8_t buf[16];
	CHECK(scion_quic_read(conn, buf, sizeof(buf)) == SCION_ERR_QUIC_CLOSED);
	CHECK(scion_quic_write(conn, "x", 1) == SCION_ERR_QUIC_CLOSED);
	CHECK(scion_quic_shutdown(conn) == SCION_ERR_QUIC_CLOSED);

	scion_quic_close(conn);
	server.stop_server();
}

TEST_CASE_FIXTURE(SocketFixture, "quic: waits_for_a_silent_server")
{
	// A bound socket that never answers
	scion::Socket *silent = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(silent);
	sockaddr_in addr = bound_address(silent);

	const scion_quic_config config = config_with_alpn(kQuicTestAlpn);
	scion_quic_conn *conn = nullptr;
	REQUIRE(scion_quic_connect(&conn, &network, reinterpret_cast<const sockaddr *>(&addr), sizeof(addr), local_ia(),
				&config)
			== 0);

	int fd = -1;
	CHECK(scion_quic_getfd(conn, &fd) == 0);
	CHECK(fd >= 0);
	const int timeout = scion_quic_timeout(conn); // the retransmission timer of the Initial packet
	CHECK(timeout > 0);
	CHECK(timeout <= 1000);

	const std::uint64_t start = now_ms();
	CHECK(scion_quic_wait(conn, 100) == 0);
	CHECK(now_ms() - start >= 90); // waited, nothing arrived
	CHECK_FALSE(scion_quic_is_established(conn));
	CHECK(scion_quic_process(conn) == 0);
	std::uint8_t buf[4];
	CHECK(scion_quic_read(conn, buf, sizeof(buf)) == SCION_ERR_WOULD_BLOCK);

	// The Initial packets of the client reach the server (padded to the full datagram size).
	std::uint8_t packet[2048];
	set_receive_timeout(silent, 2000);
	CHECK(scion_recv(silent, packet, sizeof(packet), 0) == 1200);

	scion_quic_close(conn);
}
