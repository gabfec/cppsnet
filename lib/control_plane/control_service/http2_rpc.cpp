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

#include "control_plane/control_service/http2_rpc.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <climits>
#include <cstdint>
#include <cstring>
#include <string>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#include <vector>

#if defined(__APPLE__)
#include <stdlib.h>
#else
#include <sys/random.h>
#endif

// The legacy callback API of nghttp2 is the one that the nghttp2 of the ESP-IDF component (1.62) has as well.
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
#include <nghttp2/nghttp2.h>
#include <zlib.h>

#include "scion/scion.h"

namespace scion::rpc {

namespace {

// Sending to a connection that the control service closed must not raise SIGPIPE, which would terminate the process.
#ifdef MSG_NOSIGNAL
constexpr int kSendFlags = MSG_NOSIGNAL;
#else
constexpr int kSendFlags = 0;
#endif

// How long a receive waits for data before nghttp2 is asked again (the loop in perform_read_write goes on).
constexpr time_t kReceiveTimeoutSeconds = 1;

// The size of the length prefix of a gRPC message: 1 byte compression flag and a 4 byte big endian length.
constexpr std::size_t kGrpcPrefixLen = 5;

constexpr const char kGrpcStatus[] = "grpc-status";

// The state of one call: the connection, the nghttp2 session and what was received. Closes everything when it dies.
struct Call {
	nghttp2_session *session = nullptr;
	int fd = -1;

	// The request message of the data provider
	std::span<const std::uint8_t> request;

	// The DATA frames of the response (with the gRPC prefix)
	std::vector<std::uint8_t> output;
	int grpc_status = -1;

	Call() = default;
	Call(const Call &) = delete;
	Call &operator=(const Call &) = delete;

	~Call()
	{
		if (session != nullptr) {
			nghttp2_session_del(session);
		}
		if (fd != -1) {
			(void)shutdown(fd, 0);
			(void)close(fd);
		}
	}
};

// Creates the header of a request: name and value are not copied by nghttp2 (NGHTTP2_NV_FLAG_NONE).
nghttp2_nv make_nv(const char *name, const char *value, std::size_t value_len)
{
	return { reinterpret_cast<std::uint8_t *>(const_cast<char *>(name)),
		reinterpret_cast<std::uint8_t *>(const_cast<char *>(value)), std::strlen(name), value_len,
		NGHTTP2_NV_FLAG_NONE };
}

// Protobuf messages are prefixed by 5 bytes:
// |-- (1 Byte) Compression --|-- (4 Bytes) length of protobuf message in big endian --|
// Compression is always 0x00 for the request.
ssize_t data_provider_cb(nghttp2_session *, std::int32_t, std::uint8_t *buf, std::size_t length,
	std::uint32_t *data_flags, nghttp2_data_source *source, void *)
{
	const auto *call = static_cast<const Call *>(source->ptr);
	const std::size_t data_length = call->request.size();

	std::size_t copied_length = data_length + kGrpcPrefixLen;
	if (length < copied_length) {
		copied_length = 0;
	} else {
		// Add compression and length
		buf[0] = 0x00;
		buf[1] = static_cast<std::uint8_t>((data_length >> 24) & 0xff);
		buf[2] = static_cast<std::uint8_t>((data_length >> 16) & 0xff);
		buf[3] = static_cast<std::uint8_t>((data_length >> 8) & 0xff);
		buf[4] = static_cast<std::uint8_t>(data_length & 0xff);
		if (data_length > 0) {
			std::memcpy(buf + kGrpcPrefixLen, call->request.data(), data_length);
		}
	}

	(*data_flags) |= NGHTTP2_DATA_FLAG_EOF;

	return static_cast<ssize_t>(copied_length);
}

// Based on idf-extra-components/sh2lib/sh2lib.c by Espressif Systems (Shanghai) CO LTD
// https://github.com/espressif/idf-extra-components/blob/master/sh2lib/sh2lib.c
ssize_t send_callback(nghttp2_session *, const std::uint8_t *data, std::size_t length, int, void *user_data)
{
	auto *call = static_cast<Call *>(user_data);

	ssize_t ret = 0;
	std::size_t copy_offset = 0;
	std::size_t pending_data = length;

	// Send data in 1000 byte chunks
	while (copy_offset != length) {
		const std::size_t chunk_len = pending_data > 1000 ? 1000 : pending_data;
		ssize_t subret = send(call->fd, data + copy_offset, chunk_len, kSendFlags);
		if (subret <= 0) {
			if (errno == EWOULDBLOCK) {
				subret = NGHTTP2_ERR_WOULDBLOCK;
			} else {
				subret = NGHTTP2_ERR_CALLBACK_FAILURE;
			}
			if (copy_offset == 0) {
				// If no data is transferred, send the error code
				ret = subret;
			}
			break;
		}
		copy_offset += static_cast<std::size_t>(subret);
		pending_data -= static_cast<std::size_t>(subret);
		ret += subret;
	}
	return ret;
}

ssize_t recv_callback(nghttp2_session *, std::uint8_t *buf, std::size_t length, int, void *user_data)
{
	auto *call = static_cast<Call *>(user_data);

	ssize_t ret = recv(call->fd, buf, length, 0);
	if (ret < 0) {
		if (errno == EWOULDBLOCK) {
			ret = NGHTTP2_ERR_WOULDBLOCK;
		} else {
			ret = NGHTTP2_ERR_CALLBACK_FAILURE;
		}
	} else if (ret == 0) {
		ret = NGHTTP2_ERR_EOF;
	}
	return ret;
}

int on_stream_close_callback(nghttp2_session *session, std::int32_t, std::uint32_t, void *)
{
	if (nghttp2_session_terminate_session(session, NGHTTP2_NO_ERROR) != 0) {
		return NGHTTP2_ERR_CALLBACK_FAILURE;
	}
	return 0;
}

int on_data_chunk_recv_callback(nghttp2_session *, std::uint8_t, std::int32_t, const std::uint8_t *data,
	std::size_t len, void *user_data)
{
	if (len > 0) {
		auto *call = static_cast<Call *>(user_data);
		call->output.insert(call->output.end(), data, data + len);
	}
	return 0;
}

int on_header_callback(nghttp2_session *, const nghttp2_frame *, const std::uint8_t *name, std::size_t namelen,
	const std::uint8_t *value, std::size_t valuelen, std::uint8_t, void *user_data)
{
	if (namelen == sizeof(kGrpcStatus) - 1 && std::memcmp(name, kGrpcStatus, namelen) == 0) {
		// atoi of the value, which is not NUL terminated
		int status = 0;
		for (std::size_t i = 0; i < valuelen && value[i] >= '0' && value[i] <= '9'; i++) {
			status = status * 10 + (value[i] - '0');
			if (status > 1000) {
				break;
			}
		}
		static_cast<Call *>(user_data)->grpc_status = status;
	}
	return 0;
}

Error nghttp2_init(Call &call)
{
	nghttp2_session_callbacks *callbacks;
	if (nghttp2_session_callbacks_new(&callbacks) != 0) {
		return SCION_ERR_CONTROL_SERVICE_REQUEST_FAIL;
	}
	nghttp2_session_callbacks_set_send_callback(callbacks, send_callback);
	nghttp2_session_callbacks_set_recv_callback(callbacks, recv_callback);
	nghttp2_session_callbacks_set_on_stream_close_callback(callbacks, on_stream_close_callback);
	nghttp2_session_callbacks_set_on_data_chunk_recv_callback(callbacks, on_data_chunk_recv_callback);
	nghttp2_session_callbacks_set_on_header_callback(callbacks, on_header_callback);

	const int ret = nghttp2_session_client_new(&call.session, callbacks, &call);
	nghttp2_session_callbacks_del(callbacks);
	if (ret != 0) {
		return SCION_ERR_CONTROL_SERVICE_REQUEST_FAIL;
	}

	if (nghttp2_submit_settings(call.session, NGHTTP2_FLAG_NONE, nullptr, 0) != 0) {
		return SCION_ERR_CONTROL_SERVICE_REQUEST_FAIL;
	}
	return kOk;
}

Error connect_to(Call &call, const sockaddr *dst_addr, socklen_t dst_addr_len)
{
	call.fd = socket(dst_addr->sa_family, SOCK_STREAM, 0);
	if (call.fd == -1) {
		return SCION_ERR_CONTROL_SERVICE_CONNECT_FAIL;
	}

	if (connect(call.fd, dst_addr, dst_addr_len) != 0) {
		return SCION_ERR_CONTROL_SERVICE_CONNECT_FAIL;
	}

	// The receive callback waits at most this long for data, the loop of perform_read_write then tries again
	timeval receiving_timeout;
	receiving_timeout.tv_sec = kReceiveTimeoutSeconds;
	receiving_timeout.tv_usec = 0;
	if (setsockopt(call.fd, SOL_SOCKET, SO_RCVTIMEO, &receiving_timeout, sizeof(receiving_timeout)) < 0) {
		return SCION_ERR_CONTROL_SERVICE_CONNECT_FAIL;
	}

	linger linger_opt;
	linger_opt.l_onoff = 1;
	linger_opt.l_linger = 0;
	(void)setsockopt(call.fd, SOL_SOCKET, SO_LINGER, &linger_opt, sizeof(linger_opt));

#ifdef SO_NOSIGPIPE
	// macOS has no MSG_NOSIGNAL
	int no_sigpipe = 1;
	(void)setsockopt(call.fd, SOL_SOCKET, SO_NOSIGPIPE, &no_sigpipe, sizeof(no_sigpipe));
#endif

	return nghttp2_init(call);
}

// Sends a PING with random data. The result does not matter.
void send_ping(Call &call)
{
	std::uint8_t ping_data[8];
#if defined(__APPLE__)
	arc4random_buf(ping_data, sizeof(ping_data));
#else
	const ssize_t generated_bytes = getrandom(ping_data, sizeof(ping_data), 0x0001 /* GRND_NONBLOCK */);
	if (generated_bytes < 0 || static_cast<std::size_t>(generated_bytes) < sizeof(ping_data)) {
		return;
	}
#endif
	(void)nghttp2_submit_ping(call.session, NGHTTP2_FLAG_NONE, ping_data);
}

// Sends and receives until nghttp2 wants neither any more. A negative result is an nghttp2 error.
int perform_read_write(Call &call)
{
	int want_write = nghttp2_session_want_write(call.session);
	int want_read = nghttp2_session_want_read(call.session);

	while (want_write || want_read) {
		int ret;
		if (want_write) {
			ret = nghttp2_session_send(call.session);
			if (ret != 0) {
				return ret;
			}
		}

		if (want_read) {
			ret = nghttp2_session_recv(call.session);
			if (ret != 0) {
				if (ret == NGHTTP2_ERR_EOF) {
					// The control service closed the connection
					break;
				}
				return ret;
			}
		}

		want_write = nghttp2_session_want_write(call.session);
		want_read = nghttp2_session_want_read(call.session);
	}
	return 0;
}

// Inflates a gzip stream (zlib's auto-detection also accepts deflate). Returns false if the data is invalid.
bool inflate_message(const std::uint8_t *data, std::size_t len, std::vector<std::uint8_t> &out)
{
	z_stream stream = {};
	if (inflateInit2(&stream, 15 + 32) != Z_OK) { // Auto-detect gzip/deflate
		return false;
	}

	stream.avail_in = static_cast<uInt>(len);
	stream.next_in = const_cast<Bytef *>(data);

	std::size_t decompressed_len = 0;
	out.resize(4096);

	int ret;
	do {
		constexpr std::size_t kMinAvailOut = 1024;
		if (out.size() - decompressed_len < kMinAvailOut) {
			out.resize(out.size() + kMinAvailOut);
		}

		const std::size_t avail_out = out.size() - decompressed_len;
		stream.avail_out = static_cast<uInt>(avail_out);
		stream.next_out = out.data() + decompressed_len;

		ret = inflate(&stream, Z_NO_FLUSH);
		if (ret == Z_NEED_DICT) {
			ret = Z_DATA_ERROR;
		}
		if (ret == Z_STREAM_ERROR || ret == Z_DATA_ERROR || ret == Z_MEM_ERROR) {
			(void)inflateEnd(&stream);
			return false;
		}

		decompressed_len += avail_out - stream.avail_out;
	} while (stream.avail_out == 0);

	(void)inflateEnd(&stream);
	if (ret != Z_STREAM_END) {
		return false;
	}

	out.resize(decompressed_len);
	return true;
}

} // namespace

Result<Response> request(
	const sockaddr *dst_addr, socklen_t dst_addr_len, std::string_view path, std::span<const std::uint8_t> data)
{
	// The host of the request is the IP address of the server
	char authority[INET6_ADDRSTRLEN] = {};
	if (dst_addr->sa_family == AF_INET) {
		(void)inet_ntop(AF_INET, &reinterpret_cast<const sockaddr_in *>(dst_addr)->sin_addr, authority,
			sizeof(authority));
	} else {
		(void)inet_ntop(AF_INET6, &reinterpret_cast<const sockaddr_in6 *>(dst_addr)->sin6_addr, authority,
			sizeof(authority));
	}

	Call call;
	call.request = data;

	if (const Error err = connect_to(call, dst_addr, dst_addr_len); err != kOk) {
		return fail(err);
	}

	send_ping(call);

	// The header values are NUL terminated for nghttp2's strlen-free interface by passing their lengths
	const std::string authority_str(static_cast<const char *>(authority));
	const std::string path_str(path);
	const nghttp2_nv headers[] = {
		make_nv(":method", "POST", 4),
		make_nv(":scheme", "http", 4),
		make_nv(":authority", authority_str.c_str(), authority_str.size()),
		make_nv(":path", path_str.c_str(), path_str.size()),
		make_nv("te", "trailers", 8),
		make_nv("content-type", "application/grpc+proto", 22),
		make_nv("grpc-accept-encoding", "identity, deflate, gzip", 23),
		make_nv("user-agent", "grpc-csnet/custom", 17),
	};

	nghttp2_data_provider data_provider;
	data_provider.read_callback = data_provider_cb;
	data_provider.source.ptr = &call;

	if (nghttp2_submit_request(call.session, nullptr, headers, sizeof(headers) / sizeof(headers[0]), &data_provider,
			&call)
		< 0) {
		return fail(SCION_ERR_CONTROL_SERVICE_REQUEST_FAIL);
	}

	if (perform_read_write(call) < 0) {
		return fail(SCION_ERR_CONTROL_SERVICE_REQUEST_FAIL);
	}

	Response response;
	response.grpc_status = call.grpc_status;

	// Decompress the gRPC response if it is gzip compressed, the message starts after the prefix
	const std::vector<std::uint8_t> &out = call.output;
	if (out.size() >= kGrpcPrefixLen + 2 && out[0] == 0x01) {
		// Compression flag found, there must be the gzip magic bytes at the start of the message
		if (out[5] != 0x1f || out[6] != 0x8b) {
			return fail(SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID);
		}
		if (!inflate_message(out.data() + kGrpcPrefixLen, out.size() - kGrpcPrefixLen, response.message)) {
			return fail(SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID);
		}
	} else if (out.size() >= kGrpcPrefixLen) {
		response.message.assign(out.begin() + kGrpcPrefixLen, out.end());
	}

	return response;
}

Error grpc_status_to_error(int grpc_status_code)
{
	if (grpc_status_code == -1) {
		return SCION_ERR_CONTROL_SERVICE_REQUEST_FAIL;
	}
	return SCION_ERR_CONTROL_SERVICE_ERROR;
}

} // namespace scion::rpc

#pragma GCC diagnostic pop
