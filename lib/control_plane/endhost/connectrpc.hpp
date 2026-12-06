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
#include <span>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <vector>

#include "error.hpp"

// A client of unary ConnectRPC calls over HTTP/1.1, without TLS (control_plane/endhost/connectrpc.h of csnet), see
// https://connectrpc.com/docs/protocol.

namespace scion::connectrpc {

/** An address of a server. */
struct Address {
	/** A TCP address, or the address of a Unix socket. */
	sockaddr_storage addr{};
	socklen_t addr_len = 0;
};

/** A server of unary ConnectRPC calls over HTTP/1.1 (struct scion_connectrpc_server). */
struct Server {
	/** The addresses of the host, which a call tries in order. */
	std::vector<Address> addrs;
	/** The value of the Host header. */
	std::string host;
	/** Prepended to the path of each procedure, without a trailing slash. */
	std::string path_prefix;
};

/**
 * Sets up a server from a URL of the form "http://<host>[:<port>][/<prefix>]" or "unix:<path>". The host is an IPv4
 * address, an IPv6 address in brackets, or a name, which is looked up once for all its addresses, and the URL has no
 * user information, query or fragment, and no spaces or control characters. SCION_ERR_NOT_SUPPORTED for an https URL,
 * SCION_ERR_ADDR_INVALID for another invalid URL, and SCION_ERR_CONTROL_SERVICE_CONNECT_FAIL if the name has no
 * address or cannot be looked up.
 */
[[nodiscard]] Result<Server> server_init(std::string_view url);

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
 * SCION_ERR_CONTROL_SERVICE_CONNECT_FAIL if no address accepts the connection,
 * SCION_ERR_CONTROL_SERVICE_REQUEST_FAIL if sending or receiving fails, also after a timeout of 10 s of the socket, or
 * the server closes the connection without an answer,
 * SCION_ERR_CONTROL_SERVICE_ERROR if the status of the response is not 200, and
 * SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID if the response is not a valid HTTP/1.x response. A response ends with
 * its Content-Length, its last chunk, or else when the server closes the connection.
 */
[[nodiscard]] Result<std::vector<std::uint8_t>> call(
	const Server &server, std::string_view procedure, std::span<const std::uint8_t> request);

} // namespace scion::connectrpc
