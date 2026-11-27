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

/**
 * @file quic.hpp
 *
 * QUIC client connections over SCION, the C++ API of the library scion_quic (built with -DBUILD_QUIC=ON, see
 * docs/quic.md).
 *
 * A connection carries one bidirectional stream, which the client opens once the handshake is done. The API does not
 * own an event loop: call Connection::wait() in a loop, or wait until native_handle() is readable or timeout() elapsed
 * and call Connection::process().
 */

#pragma once

#include <chrono>
#include <cstddef>
#include <memory>
#include <optional>
#include <span>
#include <string>

#include <scion/scion.hpp>

struct scion_quic_conn;

namespace scion::api::quic
{

/** The configuration of a QUIC connection. */
struct Config {
	/** The application protocol (ALPN), for example "mqtt". Required. */
	std::string alpn;
	/** The server name sent in the TLS handshake (SNI), which the certificate must be valid for. May be empty. */
	std::string server_name;
	/** The trusted CA certificates in PEM format. If empty, the certificate of the server is NOT verified. */
	std::string ca_pem;
	/** The local address to bind to, for example the address of the Wi-Fi interface. */
	std::optional<SocketAddress> local_address;
	/** The path policy of the underlying socket. If empty, the default policy. */
	Policy policy;
	/** Print a packet level log of the connection to stderr. */
	bool debug = false;
};

/** A QUIC client connection over SCION with a single bidirectional stream. It is closed when it is destroyed. */
class Connection
{
  public:
	/**
	 * Connects to a server: opens a socket of the network and starts the handshake, which continues while the
	 * connection is processed. Data written before it completes is queued. The network must outlive the connection.
	 */
	[[nodiscard]] static Result<Connection> connect(
		const Network &network, const SocketAddress &address, Ia ia, const Config &config);

	Connection(Connection &&other) noexcept;
	Connection &operator=(Connection &&other) noexcept;
	Connection(const Connection &) = delete;
	Connection &operator=(const Connection &) = delete;
	/** Closes the connection (sends a CONNECTION_CLOSE) and the underlying socket. */
	~Connection();

	/** The file descriptor of the underlying socket, to wait for incoming packets. */
	[[nodiscard]] int native_handle() const noexcept;

	/** The time until process() has to be called even if no packet arrived, std::nullopt if no timer is pending. */
	[[nodiscard]] std::optional<std::chrono::milliseconds> timeout() const;

	/**
	 * Receives the pending packets, handles the timers and sends what is due. Does not block. Fails once the
	 * connection is closed (Error::QuicClosed) or failed.
	 */
	[[nodiscard]] Result<void> process();

	/** Waits for packets or the next timer, at most timeout (std::nullopt: no limit), and processes the connection. */
	[[nodiscard]] Result<void> wait(std::optional<std::chrono::milliseconds> timeout = std::nullopt);

	/** Whether the handshake completed and the stream is open. */
	[[nodiscard]] bool is_established() const noexcept;

	/** Queues data on the stream and sends as much as flow control allows. The data is copied. */
	[[nodiscard]] Result<std::size_t> write(std::span<const std::byte> data);

	/** Finishes the sending side of the stream after the queued data. */
	[[nodiscard]] Result<void> shutdown();

	/**
	 * Reads received stream data. Does not block. Returns the number of bytes read, 0 once the server finished its side
	 * of the stream and all data was read, Error::WouldBlock if no data is available yet.
	 */
	[[nodiscard]] Result<std::size_t> read(std::span<std::byte> buffer);

  private:
	struct Closer {
		void operator()(::scion_quic_conn *conn) const noexcept;
	};

	Connection(std::unique_ptr<Policy> policy, std::unique_ptr<::scion_quic_conn, Closer> conn) noexcept;

	// The socket of the connection calls the policy, which is destroyed after it
	std::unique_ptr<Policy> policy_;
	std::unique_ptr<::scion_quic_conn, Closer> conn_;
};

} // namespace scion::api::quic
