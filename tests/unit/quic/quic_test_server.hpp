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

// A minimal QUIC server for the tests of scion_quic: one connection, one stream, on a SCION socket in the local AS
// (loopback), running in its own thread. It uses the same TLS library as scion_quic (quic_test_tls_*.cpp). A port of
// tests/unit/quic/quic_test_server.h of csnet.

#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <netinet/in.h>
#include <string>
#include <thread>
#include <vector>

#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>

#include "scion/scion.h"

inline constexpr const char *kQuicTestAlpn = "test";
inline constexpr const char *kQuicTestServerName = "quic.test";
inline constexpr std::uint64_t kQuicTestCloseError = 42;

enum class QuicTestMode {
	// When the client finished its stream: answers "echo: <data>" and finishes the stream.
	Echo,
	// When the client finished its stream: sends bulk_len bytes (byte i is i % 251) and finishes the stream.
	Bulk,
	// Closes the connection with application error kQuicTestCloseError once the handshake is done.
	Close,
	// When the client finished its stream: finishes the stream without sending data.
	Empty,
};

struct QuicTestTls;

struct QuicTestServer {
	// configuration, set before start()
	QuicTestMode mode = QuicTestMode::Echo;
	std::size_t bulk_len = 0;
	// flow control window of the stream the client sends on (default 256 KB)
	std::size_t stream_window = 0;
	// after the handshake, drops every drop_every-th packet of the client (0: none)
	std::size_t drop_every = 0;

	// state of the server thread
	struct scion_socket *socket = nullptr;
	sockaddr_in addr{}; // where the server listens (loopback, ephemeral port)
	std::thread thread;
	std::atomic<bool> stop{ false };
	QuicTestTls *tls = nullptr;
	void *tls_session = nullptr;
	ngtcp2_crypto_conn_ref conn_ref{};
	ngtcp2_conn *conn = nullptr;
	sockaddr_storage local{};
	sockaddr_storage remote{};
	socklen_t local_len = 0;
	socklen_t remote_len = 0;
	scion_ia remote_ia = 0;
	std::int64_t stream_id = -1;
	std::size_t received_packets = 0;
	std::vector<std::uint8_t> tx;
	std::size_t tx_off = 0;
	bool tx_fin = false;
	bool fin_sent = false;
	bool closed = false;

	// results, read after stop()
	bool handshake_done = false;
	std::vector<std::uint8_t> received;
	bool received_fin = false;

	QuicTestServer() = default;
	QuicTestServer(const QuicTestServer &) = delete;
	QuicTestServer &operator=(const QuicTestServer &) = delete;
	~QuicTestServer();

	/** Opens the server socket in the network of the test fixture and starts the server thread. */
	void start(struct scion_network *network);
	/** Stops the thread and frees everything but the results. */
	void stop_server();
};

// TLS of the server (quic_test_tls_quictls.cpp or quic_test_tls_picotls.cpp): certificate server.pem/server.key of
// testdata, ALPN kQuicTestAlpn.
QuicTestTls *quic_test_tls_new();
void quic_test_tls_free(QuicTestTls *tls);
// Creates the TLS session of a connection and returns the handle for ngtcp2_conn_set_tls_native_handle().
void *quic_test_tls_session_new(QuicTestTls *tls, ngtcp2_crypto_conn_ref *conn_ref, void **native_handle);
void quic_test_tls_session_free(void *session);
void quic_test_tls_random(std::uint8_t *buf, std::size_t len);

/** Reads a testdata file, empty on error. */
std::string quic_test_read_file(const char *name);
