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
#pragma once

#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <vector>

#include "error.hpp"

// A client of unary ConnectRPC calls over HTTP/1.1, with TLS for https (control_plane/endhost_api/connectrpc.h of
// csnet), see https://connectrpc.com/docs/protocol.

namespace scion::connectrpc {

/** An address of a server. */
struct Address {
	/** A TCP address. */
	sockaddr_storage addr{};
	socklen_t addr_len = 0;
};

/** The TLS configuration of an https server, with its trust anchors, which the calls share and do not change. */
struct Tls;

/**
 * Frees the TLS configuration of a server with the function of the code that created it, so that a program that
 * creates no https server does not contain the TLS of mbedTLS.
 */
struct TlsDeleter {
	void (*free)(Tls *tls) = nullptr;

	void operator()(Tls *tls) const
	{
		if (free != nullptr) {
			free(tls);
		}
	}
};

/** A server of unary ConnectRPC calls over HTTP/1.1 (struct scion_connectrpc_server). */
struct Server {
	/** The addresses of the host, which a call tries in order. */
	std::vector<Address> addrs;
	/** The value of the Host header. */
	std::string host;
	/** Prepended to the path of each procedure, without a trailing slash. */
	std::string path_prefix;
	/** The TLS configuration of an https URL, or none. */
	std::unique_ptr<Tls, TlsDeleter> tls;
	/** The name or IP address that the certificate of an https server is verified for, empty without TLS. */
	std::string tls_name;
};

/**
 * Sets up a server from a URL of the form "http://<host>[:<port>][/<prefix>]" or "https://<host>[:<port>][/<prefix>]".
 * The host is an IPv4 address, an IPv6 address in brackets, or a name, which is looked up once for all its addresses,
 * and the URL has no user information, query or fragment, and no spaces or control characters. The calls to an https
 * server use TLS 1.2 or 1.3, and verify the certificate of the server for its host with the CA certificates of a PEM
 * file, or with the CA certificates of the system if the file is nullptr, see
 * scion_topology_from_endhost_api_with_ca(). The file is not used for other URLs. SCION_ERR_ADDR_INVALID for an
 * invalid URL, SCION_ERR_CONTROL_SERVICE_CONNECT_FAIL if the name has no address or cannot be looked up,
 * SCION_ERR_FILE_NOT_FOUND if the CA certificates cannot be read, and SCION_ERR_TLS_SETUP_FAIL if they are invalid.
 */
[[nodiscard]] Result<Server> server_init(std::string_view url, const char *ca_file = nullptr);

/**
 * Parses an address of the form "<host>:<port>", where the host is an IPv4 address or an IPv6 address in brackets, and
 * the port has 1 to 5 digits, from 1 to 65535. If names are allowed, the host may also be a name, and the port may be
 * left out to use a default port.
 * SCION_ERR_ADDR_INVALID if the address is invalid, and SCION_ERR_CONTROL_SERVICE_CONNECT_FAIL if the name has no
 * address or cannot be looked up.
 */
[[nodiscard]] Result<Address> parse_address(std::string_view str, bool allow_names, std::uint16_t default_port);

/**
 * Calls a procedure, for example "/scion.endhost.v1.UnderlayService/ListUnderlays", with a request message, at the
 * first address of the server that accepts the connection. On success, returns the message of the response.
 * SCION_ERR_CONTROL_SERVICE_CONNECT_FAIL if no address accepts the connection, or if the TLS handshake with an https
 * server fails, for example as its certificate cannot be verified,
 * SCION_ERR_CONTROL_SERVICE_REQUEST_FAIL if sending or receiving fails, also after a timeout of 10 s of the socket, or
 * the server closes the connection without an answer,
 * SCION_ERR_CONTROL_SERVICE_ERROR if the status of the response is not 200, and
 * SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID if the response is not a valid HTTP/1.x response. A response ends with
 * its Content-Length, its last chunk, or else when the server closes the connection, which an https server has to do
 * with close_notify.
 */
[[nodiscard]] Result<std::vector<std::uint8_t>> call(
	const Server &server, std::string_view procedure, std::span<const std::uint8_t> request);

} // namespace scion::connectrpc
