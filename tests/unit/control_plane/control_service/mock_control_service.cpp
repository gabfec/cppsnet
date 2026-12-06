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

#include "control_plane/control_service/mock_control_service.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <nghttp2/nghttp2.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#include <zlib.h>

#include "testing.hpp"

namespace {

constexpr int kGrpcInvalidArgument = 3;
constexpr int kGrpcUnimplemented = 12;

// A connection of the mock control service, with its one request and the answer to it
struct Connection {
	int fd;
	const MockGrpcReply *reply;
	std::string path; // the path of the request
	std::vector<std::uint8_t> request; // the gRPC message of the request, with its prefix of 5 bytes
	std::vector<std::uint8_t> answer; // the gRPC message of the answer, with its prefix of 5 bytes
	std::size_t answer_sent = 0;
};

nghttp2_ssize send_callback(nghttp2_session *, const std::uint8_t *data, std::size_t length, int, void *user_data)
{
	auto *conn = static_cast<Connection *>(user_data);
	const ssize_t sent = send(conn->fd, data, length, 0);
	return sent < 0 ? NGHTTP2_ERR_CALLBACK_FAILURE : sent;
}

int on_header_callback(nghttp2_session *, const nghttp2_frame *frame, const std::uint8_t *name, std::size_t namelen,
	const std::uint8_t *value, std::size_t valuelen, std::uint8_t, void *user_data)
{
	auto *conn = static_cast<Connection *>(user_data);
	if (frame->hd.type == NGHTTP2_HEADERS && namelen == 5 && std::memcmp(name, ":path", 5) == 0) {
		conn->path.assign(reinterpret_cast<const char *>(value), valuelen);
	}
	return 0;
}

int on_data_chunk_recv_callback(
	nghttp2_session *, std::uint8_t, std::int32_t, const std::uint8_t *data, std::size_t len, void *user_data)
{
	auto *conn = static_cast<Connection *>(user_data);
	conn->request.insert(conn->request.end(), data, data + len);
	return 0;
}

// Compresses a message with gzip, or returns nothing if it cannot
std::vector<std::uint8_t> gzip(const std::vector<std::uint8_t> &message)
{
	z_stream stream{};
	if (deflateInit2(&stream, Z_DEFAULT_COMPRESSION, Z_DEFLATED, 15 + 16, 8, Z_DEFAULT_STRATEGY) != Z_OK) {
		return {};
	}
	std::vector<std::uint8_t> out(deflateBound(&stream, static_cast<uLong>(message.size())) + 64);
	stream.next_in = const_cast<Bytef *>(message.data());
	stream.avail_in = static_cast<uInt>(message.size());
	stream.next_out = out.data();
	stream.avail_out = static_cast<uInt>(out.size());
	const int ret = deflate(&stream, Z_FINISH);
	out.resize(stream.total_out);
	(void)deflateEnd(&stream);
	return ret == Z_STREAM_END ? out : std::vector<std::uint8_t>();
}

// The gRPC status of the answer: the one of the reply if the request is the expected one
int answer_status(const Connection &conn)
{
	const MockGrpcReply &reply = *conn.reply;
	if (conn.path != reply.path) {
		return kGrpcUnimplemented;
	}
	if (reply.request.has_value()
		&& (conn.request.size() != 5 + reply.request->size()
			|| !std::equal(reply.request->begin(), reply.request->end(), conn.request.begin() + 5))) {
		return kGrpcInvalidArgument;
	}
	return reply.grpc_status;
}

nghttp2_ssize answer_read_callback(nghttp2_session *session, std::int32_t stream_id, std::uint8_t *buf,
	std::size_t length, std::uint32_t *data_flags, nghttp2_data_source *, void *user_data)
{
	auto *conn = static_cast<Connection *>(user_data);
	std::size_t len = conn->answer.size() - conn->answer_sent;
	if (len > length) {
		len = length;
	}
	if (len > 0) {
		std::memcpy(buf, conn->answer.data() + conn->answer_sent, len);
	}
	conn->answer_sent += len;
	if (conn->answer_sent == conn->answer.size()) {
		// The status follows in the trailers
		*data_flags |= NGHTTP2_DATA_FLAG_EOF | NGHTTP2_DATA_FLAG_NO_END_STREAM;
		char status[16];
		(void)std::snprintf(status, sizeof(status), "%d", answer_status(*conn));
		nghttp2_nv trailers[] = { { const_cast<std::uint8_t *>(reinterpret_cast<const std::uint8_t *>("grpc-status")),
			reinterpret_cast<std::uint8_t *>(status), std::strlen("grpc-status"), std::strlen(status),
			NGHTTP2_NV_FLAG_NONE } };
		if (nghttp2_submit_trailer(session, stream_id, trailers, 1) != 0) {
			return NGHTTP2_ERR_CALLBACK_FAILURE;
		}
	}
	return static_cast<nghttp2_ssize>(len);
}

// Answers the request when it is complete
int on_frame_recv_callback(nghttp2_session *session, const nghttp2_frame *frame, void *user_data)
{
	auto *conn = static_cast<Connection *>(user_data);
	if ((frame->hd.type != NGHTTP2_HEADERS && frame->hd.type != NGHTTP2_DATA)
		|| (frame->hd.flags & NGHTTP2_FLAG_END_STREAM) == 0) {
		return 0;
	}

	const MockGrpcReply &reply = *conn->reply;
	conn->answer.clear();
	if (reply.message.has_value() && answer_status(*conn) == 0) {
		const std::vector<std::uint8_t> message = reply.gzip ? gzip(*reply.message) : *reply.message;
		const auto message_len = static_cast<std::uint32_t>(message.size());
		conn->answer = { static_cast<std::uint8_t>(reply.gzip ? 1 : 0), static_cast<std::uint8_t>(message_len >> 24),
			static_cast<std::uint8_t>(message_len >> 16), static_cast<std::uint8_t>(message_len >> 8),
			static_cast<std::uint8_t>(message_len) };
		conn->answer.insert(conn->answer.end(), message.begin(), message.end());
	}

	nghttp2_nv headers[] = {
		{ const_cast<std::uint8_t *>(reinterpret_cast<const std::uint8_t *>(":status")),
			const_cast<std::uint8_t *>(reinterpret_cast<const std::uint8_t *>("200")), 7, 3, NGHTTP2_NV_FLAG_NONE },
		{ const_cast<std::uint8_t *>(reinterpret_cast<const std::uint8_t *>("content-type")),
			const_cast<std::uint8_t *>(reinterpret_cast<const std::uint8_t *>("application/grpc")), 12, 16,
			NGHTTP2_NV_FLAG_NONE },
	};
	nghttp2_data_provider2 provider{};
	provider.read_callback = answer_read_callback;
	return nghttp2_submit_response2(session, frame->hd.stream_id, headers, 2, &provider) == 0
			   ? 0
			   : NGHTTP2_ERR_CALLBACK_FAILURE;
}

// Answers the request of one connection, until the client closes it. Returns false if the session cannot be set up.
bool serve_connection(int fd, const MockGrpcReply &reply)
{
	Connection conn{ .fd = fd, .reply = &reply, .path = {}, .request = {}, .answer = {} };
	nghttp2_session_callbacks *callbacks;
	if (nghttp2_session_callbacks_new(&callbacks) != 0) {
		return false;
	}
	nghttp2_session_callbacks_set_send_callback2(callbacks, send_callback);
	nghttp2_session_callbacks_set_on_header_callback(callbacks, on_header_callback);
	nghttp2_session_callbacks_set_on_data_chunk_recv_callback(callbacks, on_data_chunk_recv_callback);
	nghttp2_session_callbacks_set_on_frame_recv_callback(callbacks, on_frame_recv_callback);
	nghttp2_session *session;
	const int ret = nghttp2_session_server_new(&session, callbacks, &conn);
	nghttp2_session_callbacks_del(callbacks);
	if (ret != 0) {
		return false;
	}
	if (nghttp2_submit_settings(session, NGHTTP2_FLAG_NONE, nullptr, 0) != 0) {
		nghttp2_session_del(session);
		return false;
	}

	while (nghttp2_session_want_read(session) || nghttp2_session_want_write(session)) {
		if (nghttp2_session_send(session) != 0) {
			break;
		}
		std::uint8_t buf[4096];
		const ssize_t received = recv(fd, buf, sizeof(buf), 0);
		if (received <= 0 || nghttp2_session_mem_recv2(session, buf, static_cast<std::size_t>(received)) < 0) {
			break;
		}
	}
	nghttp2_session_del(session);
	return true;
}

// The child process. It uses no assertions of doctest.
[[noreturn]] void serve(int listen_fd, const std::vector<MockGrpcReply> &replies)
{
	// A test that does not make all the requests fails instead of waiting forever, and a client that closes the
	// connection does not terminate the control service
	alarm(10);
	(void)std::signal(SIGPIPE, SIG_IGN);
	for (std::size_t i = 0; i < replies.size(); i++) {
		const int fd = accept(listen_fd, nullptr, nullptr);
		if (fd < 0) {
			_exit(1);
		}
		// A request after the last one is refused
		if (i == replies.size() - 1) {
			close(listen_fd);
		}
		if (!serve_connection(fd, replies[i])) {
			_exit(1);
		}
		close(fd);
	}
	_exit(0);
}

} // namespace

MockControlService::MockControlService(const std::vector<MockGrpcReply> &replies)
{
	const int listen_fd = socket(AF_INET, SOCK_STREAM, 0);
	REQUIRE(listen_fd >= 0);
	addr_.sin_family = AF_INET;
	addr_.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	REQUIRE(bind(listen_fd, reinterpret_cast<sockaddr *>(&addr_), sizeof(addr_)) == 0);
	REQUIRE(listen(listen_fd, static_cast<int>(replies.size())) == 0);
	socklen_t addr_len = sizeof(addr_);
	REQUIRE(getsockname(listen_fd, reinterpret_cast<sockaddr *>(&addr_), &addr_len) == 0);

	pid_ = fork();
	REQUIRE(pid_ >= 0);
	if (pid_ == 0) {
		serve(listen_fd, replies);
	}
	close(listen_fd);
}

MockControlService::~MockControlService()
{
	stop();
}

void MockControlService::stop()
{
	if (pid_ <= 0) {
		return;
	}
	const pid_t pid = pid_;
	pid_ = -1;
	int status;
	REQUIRE(waitpid(pid, &status, 0) == pid);
	CHECK(WIFEXITED(status));
	CHECK(WEXITSTATUS(status) == 0);
}
