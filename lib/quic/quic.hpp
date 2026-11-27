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

// The QUIC client connection behind the C API (scion/scion_quic.h) and the C++ API (scion/quic.hpp). The connection
// type is defined in quic.cpp.

#pragma once

#include <cstddef>
#include <memory>
#include <sys/socket.h>
#include <sys/types.h>

#include "error.hpp"
#include "scion/scion.h"
#include "scion/scion_quic.h"

struct scion_quic_conn;

namespace scion::quic {

using Conn = ::scion_quic_conn;

/** Closes a connection (sends a CONNECTION_CLOSE unless it is closed already) and deletes it (scion_quic_close()). */
struct ConnCloser {
	void operator()(Conn *conn) const noexcept;
};

/** A connection that is closed when the pointer is destroyed. */
using ConnPtr = std::unique_ptr<Conn, ConnCloser>;

/**
 * Opens a SCION socket of the network, connects it to the server and starts the QUIC handshake
 * (scion_quic_connect()). The network must outlive the connection. config.alpn is required.
 */
[[nodiscard]] Result<ConnPtr> conn_connect(const struct ::scion_network &network, const sockaddr *addr,
	socklen_t addrlen, scion_ia ia, const scion_quic_config &config);

/** The file descriptor of the underlying socket (scion_quic_getfd()). */
[[nodiscard]] int conn_fd(const Conn &conn) noexcept;

/** The milliseconds until conn_process() is due, 0 if now, -1 if no timer is pending (scion_quic_timeout()). */
[[nodiscard]] int conn_timeout(const Conn &conn);

/** Receives the pending packets, handles the timers and sends what is due (scion_quic_process()). */
[[nodiscard]] Error conn_process(Conn &conn);

/** Waits for packets or the next timer, at most timeout_ms (-1: no limit), and processes (scion_quic_wait()). */
[[nodiscard]] Error conn_wait(Conn &conn, int timeout_ms);

/** Whether the handshake completed and the stream is open (scion_quic_is_established()). */
[[nodiscard]] bool conn_is_established(const Conn &conn) noexcept;

/** Queues data on the stream (scion_quic_write()). Returns len or a negative error. */
[[nodiscard]] ssize_t conn_write(Conn &conn, const void *buf, std::size_t len);

/** Finishes the sending side of the stream (scion_quic_shutdown()). */
[[nodiscard]] Error conn_shutdown(Conn &conn);

/**
 * Reads received stream data (scion_quic_read()): the number of bytes, 0 at the end of the stream,
 * SCION_ERR_WOULD_BLOCK if no data is available yet, another negative error if the connection failed.
 */
[[nodiscard]] ssize_t conn_read(Conn &conn, void *buf, std::size_t len);

} // namespace scion::quic
