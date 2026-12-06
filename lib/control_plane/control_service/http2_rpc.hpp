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
#include <string_view>
#include <sys/socket.h>
#include <vector>

#include "error.hpp"

namespace scion::rpc {

/** The reply of a unary gRPC call. */
struct Response {
	/** The grpc-status of the trailers, -1 if the server did not send one. */
	int grpc_status = -1;
	/**
	 * The response message (a protobuf message): the 5 byte gRPC length prefix is removed and the message is
	 * decompressed if the server compressed it (gzip, flag byte 1; the inflate uses zlib).
	 */
	std::vector<std::uint8_t> message;
};

/**
 * Makes a unary gRPC call over HTTP/2 without TLS (prior knowledge) with nghttp2, as lib/control_plane/control_service/http2_rpc.c of csnet:
 * connects a TCP socket to dst_addr, sends the connection preface and a PING, then a POST request with the headers
 * :method POST, :scheme http, :authority, :path, te trailers, content-type application/grpc+proto,
 * grpc-accept-encoding identity, deflate, gzip, user-agent grpc-csnet/custom, and the request message with the gRPC
 * length prefix (flag 0, 4 byte big endian length), then reads until the stream is closed.
 *
 * @param dst_addr The address of the server and its length. The :authority of the request is its IP address.
 * @param path The gRPC method, e.g. "/proto.control_plane.v1.SegmentLookupService/Segments".
 * @param data The serialized request message (without length prefix).
 * @return The response, or SCION_ERR_CONTROL_SERVICE_CONNECT_FAIL if the connection fails,
 * SCION_ERR_CONTROL_SERVICE_REQUEST_FAIL if sending, receiving or the HTTP/2 session fails (also if the server closes
 * the connection or sends something that is not HTTP/2), SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID if the response
 * cannot be decompressed. The grpc-status is not turned into an error here, see Response::grpc_status.
 */
[[nodiscard]] Result<Response> request(
	const sockaddr *dst_addr, socklen_t dst_addr_len, std::string_view path, std::span<const std::uint8_t> data);

/** The error for a gRPC status code that is not 0. The status code is -1 if the server did not send one. */
[[nodiscard]] Error grpc_status_to_error(int grpc_status_code);

} // namespace scion::rpc
