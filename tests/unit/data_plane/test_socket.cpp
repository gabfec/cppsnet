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

#include <arpa/inet.h>
#include <array>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <memory>
#include <netinet/in.h>
#include <string>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>
#include <vector>

#include "common/hop_field.hpp"
#include "common/info_field.hpp"
#include "common/isd_as.hpp"
#include "control_plane/network.hpp"
#include "control_plane/topology.hpp"
#include "data_plane/checksum.hpp"
#include "data_plane/packet.hpp"
#include "data_plane/path.hpp"
#include "data_plane/scmp.hpp"
#include "data_plane/socket.hpp"
#include "data_plane/socket_fixture.hpp"
#include "data_plane/udp.hpp"
#include "scion/scion.h"
#include "scion/scion_path.h"
#include "scion/scion_policy.h"
#include "scion/scion_scmp.h"
#include "scion/scion_selector.h"
#include "testing.hpp"
#include "util/endian.hpp"

#ifdef __linux__
#include <linux/errqueue.h>
#include <linux/net_tstamp.h>
#endif

namespace {

#ifdef __linux__
// A buffer for the control message with the timestamps of the kernel. The union gives it the alignment of a control
// message header, which a plain char array does not guarantee.
union ControlBuffer {
	char buf[CMSG_SPACE(sizeof(struct scm_timestamping))];
	cmsghdr align;
};
#endif

sockaddr *as_sockaddr(void *addr)
{
	return static_cast<sockaddr *>(addr);
}

TEST_CASE_FIXTURE(SocketFixture, "socket: socket_creation_errors")
{
	scion::Socket *sock;

	CHECK(scion_socket(&sock, SCION_AF_INET6, SCION_SOCK_DGRAM, SCION_PROTO_UDP, &network)
		  == SCION_ERR_NETWORK_ADDR_FAMILY_MISMATCH);
	CHECK(scion_socket(&sock, static_cast<scion_addr_family>(0), SCION_SOCK_DGRAM, SCION_PROTO_UDP, nullptr)
		  == SCION_ERR_ADDR_FAMILY_UNKNOWN);
	CHECK(scion_socket(&sock, SCION_AF_INET, SCION_SOCK_DGRAM, SCION_PROTO_SCMP, &network)
		  == SCION_ERR_PROTO_INCOMPATIBLE);
	CHECK(scion_socket(&sock, SCION_AF_INET, SOCK_STREAM, SCION_PROTO_UDP, &network) == SCION_ERR_SOCK_TYPE_UNKNOWN);
	CHECK(scion_socket(&sock, SCION_AF_INET, SCION_SOCK_RAW, static_cast<scion_proto>(99), &network)
		  == SCION_ERR_PROTO_UNKNOWN);
}

TEST_CASE_FIXTURE(SocketFixture, "socket: socket_without_network")
{
	scion::Socket *sock;
	REQUIRE(scion_socket(&sock, SCION_AF_INET, SCION_SOCK_DGRAM, SCION_PROTO_UDP, nullptr) == 0);

	sockaddr_in dst = loopback_addr(30000);
	CHECK(scion_send(sock, "x", 1, 0) == SCION_ERR_NETWORK_UNKNOWN);
	CHECK(scion_connect(sock, as_sockaddr(&dst), sizeof(dst), 0) == SCION_ERR_NETWORK_UNKNOWN);

	// Binding works, but without a network the socket has no ISD-AS.
	sockaddr_in addr = loopback_addr(0);
	CHECK(scion_bind(sock, as_sockaddr(&addr), sizeof(addr)) == 0);
	scion_ia ia;
	CHECK(scion_getsockname(sock, nullptr, nullptr, &ia) == SCION_ERR_NETWORK_UNKNOWN);

	CHECK(scion_close(sock) == 0);
}

TEST_CASE_FIXTURE(SocketFixture, "socket: socket_bind_and_getsockname")
{
	scion::Socket *sock = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);

	sockaddr_in addr;
	socklen_t len = sizeof(addr);
	CHECK(scion_getsockname(sock, as_sockaddr(&addr), &len, nullptr) == SCION_ERR_NOT_BOUND);

	bind_loopback(sock);
	sockaddr_in bound = bound_address(sock);
	CHECK(bound.sin_family == AF_INET);
	CHECK(ntohl(bound.sin_addr.s_addr) == INADDR_LOOPBACK);
	CHECK(bound.sin_port != 0);

	scion_ia ia;
	CHECK(scion_getsockname(sock, nullptr, nullptr, &ia) == 0);
	CHECK(ia == scion_topology_get_local_ia(&topology));

	len = 1;
	CHECK(scion_getsockname(sock, as_sockaddr(&addr), &len, nullptr) == SCION_ERR_ADDR_BUF_TOO_SMALL);

	CHECK(scion_bind(sock, as_sockaddr(&bound), sizeof(bound)) == SCION_ERR_ALREADY_BOUND);
}

TEST_CASE_FIXTURE(SocketFixture, "socket: socket_bind_errors")
{
	scion::Socket *first = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	scion::Socket *second = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(first);
	sockaddr_in bound = bound_address(first);

	CHECK(scion_bind(second, as_sockaddr(&bound), sizeof(bound)) == SCION_ERR_ADDR_IN_USE);

	sockaddr_in6 addr6{};
	addr6.sin6_family = AF_INET6;
	addr6.sin6_addr = IN6ADDR_LOOPBACK_INIT;
	CHECK(scion_bind(second, as_sockaddr(&addr6), sizeof(addr6)) == SCION_ERR_ADDR_FAMILY_MISMATCH);

	sockaddr unknown_family{};
	unknown_family.sa_family = AF_UNIX;
	CHECK(scion_bind(second, &unknown_family, sizeof(unknown_family)) == SCION_ERR_ADDR_FAMILY_UNKNOWN);
}

TEST_CASE_FIXTURE(SocketFixture, "socket: socket_options")
{
	scion::Socket *sock = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);

	// SCION_SO_DEBUG is handled by the library itself.
	bool debug = true;
	socklen_t len = sizeof(debug);
	CHECK(scion_getsockopt(sock, SOL_SOCKET, SCION_SO_DEBUG, &debug, &len) == 0);
	CHECK_FALSE(debug);

	debug = true;
	CHECK(scion_setsockopt(sock, SOL_SOCKET, SCION_SO_DEBUG, &debug, sizeof(debug)) == 0);
	debug = false;
	CHECK(scion_getsockopt(sock, SOL_SOCKET, SCION_SO_DEBUG, &debug, &len) == 0);
	CHECK(debug);

	len = 0;
	CHECK(scion_getsockopt(sock, SOL_SOCKET, SCION_SO_DEBUG, &debug, &len) == SCION_ERR_BUF_TOO_SMALL);

	// Everything else is passed to the underlying socket.
	timeval timeout{};
	timeout.tv_sec = 1;
	timeout.tv_usec = 500000;
	CHECK(scion_setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0);
	timeval actual{};
	len = sizeof(actual);
	CHECK(scion_getsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &actual, &len) == 0);
	CHECK(actual.tv_sec == 1);
	CHECK(actual.tv_usec == 500000);

	int unknown_option = 0;
	len = sizeof(unknown_option);
	CHECK(scion_getsockopt(sock, SOL_SOCKET, 9999, &unknown_option, &len) == SCION_ERR_SOCK_OPT_INVALID);
}

TEST_CASE_FIXTURE(SocketFixture, "socket: socket_unsupported_flags")
{
	scion::Socket *sock = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(sock);

	sockaddr_in dst = loopback_addr(30000);
	scion_ia local_ia = scion_topology_get_local_ia(&topology);
	CHECK(scion_sendto(sock, "x", 1, MSG_OOB, as_sockaddr(&dst), sizeof(dst), local_ia, nullptr)
		  == SCION_ERR_FLAG_NOT_IMPLEMENTED);

	char buf[8];
	CHECK(scion_recv(sock, buf, sizeof(buf), MSG_WAITALL) == SCION_ERR_FLAG_NOT_IMPLEMENTED);
}

TEST_CASE_FIXTURE(SocketFixture, "socket: socket_send_without_destination")
{
	scion::Socket *sock = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);

	// Neither a destination address nor a connected socket.
	CHECK(scion_sendto(sock, "x", 1, 0, nullptr, 0, 0, nullptr) == SCION_ERR_NOT_CONNECTED);
}

TEST_CASE_FIXTURE(SocketFixture, "socket: socket_send_path_for_other_destination")
{
	scion::Socket *sock = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(sock);

	scion_ia local_ia = scion_topology_get_local_ia(&topology);
	scion::Path path;
	path.src = local_ia;
	path.dst = local_ia + 1;
	path.path_type = scion::PathType::Empty;

	sockaddr_in dst = loopback_addr(30000);
	CHECK(scion_sendto(sock, "x", 1, 0, as_sockaddr(&dst), sizeof(dst), local_ia, &path) == SCION_ERR_DST_MISMATCH);
}

TEST_CASE_FIXTURE(SocketFixture, "socket: socket_connect_address_family_mismatch")
{
	scion::Socket *sock = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);

	// An IPv6 destination in an IPv4 network.
	sockaddr_in6 dst{};
	dst.sin6_family = AF_INET6;
	dst.sin6_addr = IN6ADDR_LOOPBACK_INIT;
	dst.sin6_port = htons(30000);
	scion_ia local_ia = scion_topology_get_local_ia(&topology);
	CHECK(scion_connect(sock, as_sockaddr(&dst), sizeof(dst), local_ia) == SCION_ERR_ADDR_FAMILY_MISMATCH);
}

void count_policy_calls(scion_path_collection *paths, void *ctx)
{
	(void)paths;
	(*static_cast<int *>(ctx))++;
}

bool reject_path(scion_path *path, void *ctx)
{
	(void)path;
	(void)ctx;
	return false;
}

void remove_all_paths(scion_path_collection *paths, void *ctx)
{
	(void)ctx;
	scion_path_predicate predicate{};
	predicate.fn = reject_path;
	scion_path_collection_filter(paths, predicate);
}

TEST_CASE_FIXTURE(SocketFixture, "socket: socket_sendto_applies_the_policy")
{
	scion::Socket *sender = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	scion::Socket *receiver = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(receiver);
	sockaddr_in receiver_addr = bound_address(receiver);

	int calls = 0;
	scion_policy policy{};
	policy.fn = count_policy_calls;
	policy.ctx = &calls;
	CHECK(scion_setsockpolicy(sender, &policy) == 0);

	CHECK(scion_sendto(sender, "hello", 5, 0, as_sockaddr(&receiver_addr), sizeof(receiver_addr), local_ia(), nullptr)
		  == 5);
	CHECK(calls == 1);
}

TEST_CASE_FIXTURE(SocketFixture, "socket: socket_sendto_policy_removes_all_paths")
{
	scion::Socket *sender = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	scion::Socket *receiver = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(receiver);
	sockaddr_in receiver_addr = bound_address(receiver);

	scion_policy policy{};
	policy.fn = remove_all_paths;
	policy.ctx = nullptr;
	CHECK(scion_setsockpolicy(sender, &policy) == 0);

	CHECK(scion_sendto(sender, "hello", 5, 0, as_sockaddr(&receiver_addr), sizeof(receiver_addr), local_ia(), nullptr)
		  == SCION_ERR_NO_PATHS);
}

// The policy is applied when the paths are fetched, so it counts the fetches.
TEST_CASE_FIXTURE(SocketFixture, "socket: socket_sendto_fetches_the_paths_once")
{
	scion::Socket *sender = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	scion::Socket *receiver = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(receiver);
	sockaddr_in receiver_addr = bound_address(receiver);

	int calls = 0;
	scion_policy policy{};
	policy.fn = count_policy_calls;
	policy.ctx = &calls;
	CHECK(scion_setsockpolicy(sender, &policy) == 0);

	for (int i = 0; i < 3; i++) {
		CHECK(scion_sendto(
				  sender, "hello", 5, 0, as_sockaddr(&receiver_addr), sizeof(receiver_addr), local_ia(), nullptr)
			  == 5);
	}
	CHECK(calls == 1);
}

TEST_CASE_FIXTURE(SocketFixture, "socket: socket_policy_drops_the_cached_paths")
{
	scion::Socket *sender = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	scion::Socket *receiver = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(receiver);
	sockaddr_in receiver_addr = bound_address(receiver);

	int calls = 0;
	scion_policy policy{};
	policy.fn = count_policy_calls;
	policy.ctx = &calls;
	CHECK(scion_setsockpolicy(sender, &policy) == 0);
	CHECK(scion_sendto(sender, "hello", 5, 0, as_sockaddr(&receiver_addr), sizeof(receiver_addr), local_ia(), nullptr)
		  == 5);

	CHECK(scion_setsockpolicy(sender, &policy) == 0);
	CHECK(scion_sendto(sender, "hello", 5, 0, as_sockaddr(&receiver_addr), sizeof(receiver_addr), local_ia(), nullptr)
		  == 5);
	CHECK(calls == 2);
}

TEST_CASE_FIXTURE(SocketFixture, "socket: socket_udp_round_trip")
{
	scion::Socket *sender = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	scion::Socket *receiver = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(sender);
	sockaddr_in sender_addr = bound_address(sender);
	bind_loopback(receiver);
	sockaddr_in receiver_addr = bound_address(receiver);
	set_receive_timeout(receiver, 1000);

	CHECK(scion_sendto(sender, "hello", 5, 0, as_sockaddr(&receiver_addr), sizeof(receiver_addr), local_ia(), nullptr)
		  == 5);

	char buf[16] = { 0 };
	sockaddr_in from;
	socklen_t from_len = sizeof(from);
	scion_ia from_ia = 0;
	scion_path *path;
	REQUIRE(scion_path_create(&path) == 0);
	CHECK(scion_recvfrom(receiver, buf, sizeof(buf), 0, as_sockaddr(&from), &from_len, &from_ia, path) == 5);

	CHECK(std::memcmp(buf, "hello", 5) == 0);
	CHECK(from.sin_family == AF_INET);
	CHECK(ntohl(from.sin_addr.s_addr) == INADDR_LOOPBACK);
	CHECK(from.sin_port == sender_addr.sin_port);
	CHECK(from_ia == local_ia());
	CHECK(path->path_type == scion::PathType::Empty);

	scion_path_free(path);
}

TEST_CASE_FIXTURE(SocketFixture, "socket: socket_empty_payload")
{
	scion::Socket *sender = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	scion::Socket *receiver = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(sender);
	bind_loopback(receiver);
	sockaddr_in receiver_addr = bound_address(receiver);
	set_receive_timeout(receiver, 1000);

	CHECK(scion_sendto(sender, "", 0, 0, as_sockaddr(&receiver_addr), sizeof(receiver_addr), local_ia(), nullptr) == 0);

	char buf[16];
	CHECK(scion_recv(receiver, buf, sizeof(buf), 0) == 0);
}

TEST_CASE_FIXTURE(SocketFixture, "socket: socket_receive_is_truncated_to_the_buffer")
{
	scion::Socket *sender = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	scion::Socket *receiver = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(sender);
	bind_loopback(receiver);
	sockaddr_in receiver_addr = bound_address(receiver);
	set_receive_timeout(receiver, 1000);

	CHECK(scion_sendto(
			  sender, "0123456789", 10, 0, as_sockaddr(&receiver_addr), sizeof(receiver_addr), local_ia(), nullptr)
		  == 10);

	char buf[4];
	CHECK(scion_recv(receiver, buf, sizeof(buf), 0) == 4);
	CHECK(std::memcmp(buf, "0123", 4) == 0);
}

// Longer than the head buffer of a receive, so the data continues in the buffers of the caller.
constexpr std::size_t kLongDataLen = 3000;

std::array<std::uint8_t, kLongDataLen> long_data()
{
	std::array<std::uint8_t, kLongDataLen> data;
	for (std::size_t i = 0; i < kLongDataLen; i++) {
		data[i] = static_cast<std::uint8_t>(i % 251);
	}
	return data;
}

// A packet that is much longer than the buffer is truncated, not dropped.
TEST_CASE_FIXTURE(SocketFixture, "socket: socket_receive_truncates_a_long_packet")
{
	scion::Socket *sender = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	scion::Socket *receiver = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(sender);
	bind_loopback(receiver);
	sockaddr_in receiver_addr = bound_address(receiver);
	set_receive_timeout(receiver, 1000);

	const auto data = long_data();
	CHECK(scion_sendto(sender, data.data(), data.size(), 0, as_sockaddr(&receiver_addr), sizeof(receiver_addr),
			  local_ia(), nullptr)
		  == static_cast<ssize_t>(data.size()));

	std::uint8_t buf[16];
	iovec iov{ buf, sizeof(buf) };
	msghdr msg{};
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	CHECK(scion_recvmsg(receiver, &msg, 0, nullptr, nullptr) == static_cast<ssize_t>(sizeof(buf)));
	CHECK(std::memcmp(buf, data.data(), sizeof(buf)) == 0);
	CHECK((msg.msg_flags & MSG_TRUNC) != 0);
}

// The buffers are parts of one array, so the data that is received in them can be compared at once.
void receive_long_data_into_buffers(
	SocketFixture &fixture, std::span<const std::size_t> buffer_lens, std::size_t expected_len, bool expected_truncated)
{
	scion::Socket *sender = fixture.open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	scion::Socket *receiver = fixture.open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(sender);
	bind_loopback(receiver);
	sockaddr_in receiver_addr = bound_address(receiver);
	set_receive_timeout(receiver, 1000);

	const auto data = long_data();
	CHECK(scion_sendto(sender, data.data(), data.size(), 0, as_sockaddr(&receiver_addr), sizeof(receiver_addr),
			  fixture.local_ia(), nullptr)
		  == static_cast<ssize_t>(data.size()));

	std::array<std::uint8_t, kLongDataLen + 100> buf{};
	std::array<iovec, 4> iov{};
	std::size_t offset = 0;
	for (std::size_t i = 0; i < buffer_lens.size(); i++) {
		iov[i] = iovec{ buf.data() + offset, buffer_lens[i] };
		offset += buffer_lens[i];
	}
	msghdr msg{};
	msg.msg_iov = iov.data();
	msg.msg_iovlen = buffer_lens.size();
	CHECK(scion_recvmsg(receiver, &msg, 0, nullptr, nullptr) == static_cast<ssize_t>(expected_len));
	CHECK(std::memcmp(buf.data(), data.data(), expected_len) == 0);
	CHECK(((msg.msg_flags & MSG_TRUNC) != 0) == expected_truncated);
}

TEST_CASE_FIXTURE(SocketFixture, "socket: socket_receive_into_several_buffers")
{
	const std::size_t buffer_lens[] = { 7, 0, 1000, kLongDataLen + 100 - 1007 };
	receive_long_data_into_buffers(*this, buffer_lens, kLongDataLen, false);
}

TEST_CASE_FIXTURE(SocketFixture, "socket: socket_receive_truncates_several_buffers")
{
	const std::size_t buffer_lens[] = { 7, 1000, 993 };
	receive_long_data_into_buffers(*this, buffer_lens, 2000, true);
}

TEST_CASE_FIXTURE(SocketFixture, "socket: socket_receive_too_many_buffers")
{
	scion::Socket *receiver = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(receiver);

	char data[1];
	std::array<iovec, SCION_IOV_MAX + 1> iov;
	iov.fill(iovec{ data, 0 });
	msghdr msg{};
	msg.msg_iov = iov.data();
	msg.msg_iovlen = iov.size();
	CHECK(scion_recvmsg(receiver, &msg, MSG_DONTWAIT, nullptr, nullptr) == SCION_ERR_MSG_TOO_LARGE);
}

TEST_CASE_FIXTURE(SocketFixture, "socket: socket_receive_without_data_would_block")
{
	scion::Socket *sock = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(sock);

	char buf[4];
	CHECK(scion_recv(sock, buf, sizeof(buf), MSG_DONTWAIT) == SCION_ERR_WOULD_BLOCK);

	set_receive_timeout(sock, 50);
	CHECK(scion_recv(sock, buf, sizeof(buf), 0) == SCION_ERR_WOULD_BLOCK);
}

TEST_CASE_FIXTURE(SocketFixture, "socket: socket_connected_round_trip")
{
	scion::Socket *client = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	scion::Socket *server = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(client);
	sockaddr_in client_addr = bound_address(client);
	bind_loopback(server);
	sockaddr_in server_addr = bound_address(server);
	set_receive_timeout(client, 1000);
	set_receive_timeout(server, 1000);

	scion_ia ia = local_ia();
	CHECK(scion_connect(client, as_sockaddr(&server_addr), sizeof(server_addr), ia) == 0);
	CHECK(scion_connect(server, as_sockaddr(&client_addr), sizeof(client_addr), ia) == 0);

	char buf[16] = { 0 };
	CHECK(scion_send(client, "ping", 4, 0) == 4);
	CHECK(scion_recv(server, buf, sizeof(buf), 0) == 4);
	CHECK(std::memcmp(buf, "ping", 4) == 0);

	CHECK(scion_send(server, "pong", 4, 0) == 4);
	CHECK(scion_recv(client, buf, sizeof(buf), 0) == 4);
	CHECK(std::memcmp(buf, "pong", 4) == 0);
}

TEST_CASE_FIXTURE(SocketFixture, "socket: socket_connected_ignores_other_senders")
{
	scion::Socket *peer = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	scion::Socket *stranger = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	scion::Socket *server = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(peer);
	sockaddr_in peer_addr = bound_address(peer);
	bind_loopback(stranger);
	bind_loopback(server);
	sockaddr_in server_addr = bound_address(server);
	set_receive_timeout(server, 1000);

	CHECK(scion_connect(server, as_sockaddr(&peer_addr), sizeof(peer_addr), local_ia()) == 0);

	// The stranger's packet arrives first but must be skipped.
	CHECK(scion_sendto(stranger, "stranger", 8, 0, as_sockaddr(&server_addr), sizeof(server_addr), local_ia(), nullptr)
		  == 8);
	CHECK(scion_sendto(peer, "peer", 4, 0, as_sockaddr(&server_addr), sizeof(server_addr), local_ia(), nullptr) == 4);

	char buf[16] = { 0 };
	CHECK(scion_recv(server, buf, sizeof(buf), 0) == 4);
	CHECK(std::memcmp(buf, "peer", 4) == 0);
}

TEST_CASE_FIXTURE(SocketFixture, "socket: socket_scmp_echo_round_trip")
{
	scion::Socket *sender = open_socket(SCION_SOCK_RAW, SCION_PROTO_SCMP);
	scion::Socket *receiver = open_socket(SCION_SOCK_RAW, SCION_PROTO_SCMP);
	bind_loopback(sender);
	bind_loopback(receiver);
	sockaddr_in receiver_addr = bound_address(receiver);
	set_receive_timeout(receiver, 1000);

	std::uint8_t data[] = { 1, 2, 3 };
	scion_scmp_echo echo{};
	echo.type = SCION_SCMP_TYPE_ECHO_REQUEST;
	echo.id = 7;
	echo.seqno = 3;
	echo.data = data;
	echo.data_length = sizeof(data);
	std::vector<std::uint8_t> request(scion_scmp_echo_len(&echo));
	CHECK(scion_scmp_echo_serialize(&echo, request.data(), static_cast<std::uint16_t>(request.size())) == 0);

	CHECK(scion_sendto(sender, request.data(), request.size(), 0, as_sockaddr(&receiver_addr), sizeof(receiver_addr),
			  local_ia(), nullptr)
		  == static_cast<ssize_t>(request.size()));

	std::uint8_t buf[32];
	sockaddr_in from;
	socklen_t from_len = sizeof(from);
	CHECK(scion_recvfrom(receiver, buf, sizeof(buf), 0, as_sockaddr(&from), &from_len, nullptr, nullptr)
		  == static_cast<ssize_t>(request.size()));

	scion_scmp_echo received;
	CHECK(scion_scmp_echo_deserialize(buf, static_cast<std::uint16_t>(request.size()), &received) == 0);
	CHECK(received.type == SCION_SCMP_TYPE_ECHO_REQUEST);
	CHECK(received.id == 7);
	CHECK(received.seqno == 3);
	CHECK(received.data_length == sizeof(data));
	CHECK(std::memcmp(received.data, data, sizeof(data)) == 0);

	// SCMP has no ports.
	CHECK(ntohl(from.sin_addr.s_addr) == INADDR_LOOPBACK);
	CHECK(from.sin_port == 0);
}

struct ScmpErrorRecord {
	int calls;
	scion_scmp_type type;
	std::uint8_t code;
	std::uint16_t packet_length;
};

void record_scmp_error(const scion_scmp_error *scmp_error, void *ctx)
{
	auto *record = static_cast<ScmpErrorRecord *>(ctx);
	record->calls++;
	record->type = scmp_error->type;
	record->code = scmp_error->code;
	record->packet_length = scmp_error->packet_length;
}

// The automated version of the scmp_error and scmp_error_generator examples.
TEST_CASE_FIXTURE(SocketFixture, "socket: socket_scmp_error_calls_the_callback")
{
	scion::Socket *generator = open_socket(SCION_SOCK_RAW, SCION_PROTO_SCMP);
	scion::Socket *sock = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(generator);
	bind_loopback(sock);
	sockaddr_in sock_addr = bound_address(sock);
	set_receive_timeout(sock, 100);

	ScmpErrorRecord record{};
	scion_scmp_error_handler handler{};
	handler.fn = record_scmp_error;
	handler.ctx = &record;
	CHECK(scion_setsockerrhandler(sock, &handler) == 0);

	// Destination unreachable, code 4 (port unreachable), with two bytes of the offending packet.
	const std::uint8_t error[] = { 0x01, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xaa, 0xbb };
	CHECK(scion_sendto(generator, error, sizeof(error), 0, as_sockaddr(&sock_addr), sizeof(sock_addr), local_ia(),
			  nullptr)
		  == static_cast<ssize_t>(sizeof(error)));

	// The error is not returned as data.
	char buf[16];
	CHECK(scion_recv(sock, buf, sizeof(buf), 0) == SCION_ERR_WOULD_BLOCK);

	CHECK(record.calls == 1);
	CHECK(record.type == 1);
	CHECK(record.code == 4);
	CHECK(record.packet_length == 2);
}

TEST_CASE_FIXTURE(SocketFixture, "socket: socket_scmp_error_with_small_buffer")
{
	scion::Socket *generator = open_socket(SCION_SOCK_RAW, SCION_PROTO_SCMP);
	scion::Socket *sock = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(generator);
	bind_loopback(sock);
	sockaddr_in sock_addr = bound_address(sock);
	set_receive_timeout(sock, 100);

	ScmpErrorRecord record{};
	scion_scmp_error_handler handler{};
	handler.fn = record_scmp_error;
	handler.ctx = &record;
	CHECK(scion_setsockerrhandler(sock, &handler) == 0);

	scion_scmp_error error{};
	error.type = SCION_SCMP_TYPE_EXTERNAL_INTERFACE_DOWN;
	error.info.external_interface_down.ia = local_ia();
	error.info.external_interface_down.interface = 5;
	std::uint8_t message[64];
	std::size_t message_len = scion::scmp_error_len(error);
	REQUIRE(message_len <= sizeof(message));
	CHECK(scion::scmp_error_serialize(error, message) == 0);
	CHECK(scion_sendto(generator, message, message_len, 0, as_sockaddr(&sock_addr), sizeof(sock_addr), local_ia(),
			  nullptr)
		  == static_cast<ssize_t>(message_len));

	// The buffer is smaller than the error message
	char buf[4];
	CHECK(scion_recv(sock, buf, sizeof(buf), 0) == SCION_ERR_WOULD_BLOCK);

	CHECK(record.calls == 1);
	CHECK(record.type == SCION_SCMP_TYPE_EXTERNAL_INTERFACE_DOWN);
}

TEST_CASE_FIXTURE(SocketFixture, "socket: socket_invalid_scmp_error_is_ignored")
{
	scion::Socket *generator = open_socket(SCION_SOCK_RAW, SCION_PROTO_SCMP);
	scion::Socket *sock = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(generator);
	bind_loopback(sock);
	sockaddr_in sock_addr = bound_address(sock);
	set_receive_timeout(sock, 100);

	ScmpErrorRecord record{};
	scion_scmp_error_handler handler{};
	handler.fn = record_scmp_error;
	handler.ctx = &record;
	CHECK(scion_setsockerrhandler(sock, &handler) == 0);

	// Type 3 is not defined, and the second message is too short for its type.
	const std::vector<std::uint8_t> unknown_type = { 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
	const std::vector<std::uint8_t> too_short = { 0x01, 0x04, 0x00, 0x00 };
	const std::vector<const std::vector<std::uint8_t> *> errors = { &unknown_type, &too_short };
	for (const std::vector<std::uint8_t> *error : errors) {
		CHECK(scion_sendto(generator, error->data(), error->size(), 0, as_sockaddr(&sock_addr), sizeof(sock_addr),
				  local_ia(), nullptr)
			  == static_cast<ssize_t>(error->size()));

		char buf[16];
		CHECK(scion_recv(sock, buf, sizeof(buf), 0) == SCION_ERR_WOULD_BLOCK);
	}

	CHECK(record.calls == 0);
}

TEST_CASE_FIXTURE(SocketFixture, "socket: socket_scmp_informational_message_is_not_an_error")
{
	scion::Socket *generator = open_socket(SCION_SOCK_RAW, SCION_PROTO_SCMP);
	scion::Socket *sock = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(generator);
	bind_loopback(sock);
	sockaddr_in sock_addr = bound_address(sock);
	set_receive_timeout(sock, 100);

	ScmpErrorRecord record{};
	scion_scmp_error_handler handler{};
	handler.fn = record_scmp_error;
	handler.ctx = &record;
	CHECK(scion_setsockerrhandler(sock, &handler) == 0);

	// An echo request is neither an error nor UDP, so a UDP socket skips it.
	const std::uint8_t echo[] = { 0x80, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01 };
	CHECK(scion_sendto(generator, echo, sizeof(echo), 0, as_sockaddr(&sock_addr), sizeof(sock_addr), local_ia(),
			  nullptr)
		  == static_cast<ssize_t>(sizeof(echo)));

	char buf[16];
	CHECK(scion_recv(sock, buf, sizeof(buf), 0) == SCION_ERR_WOULD_BLOCK);
	CHECK(record.calls == 0);
}

// Builds a path of two hop fields, from this AS through interface 11 to a neighbor entered through interface 12.
void init_two_hop_path(scion::Path &path, const sockaddr_in &next_hop, scion_ia ia)
{
	scion::PathMetaHdr hdr;
	hdr.seg_len = { 2, 0, 0 };
	scion::InfoField info;
	info.cons_dir = true;
	std::array<scion::HopField, 2> hops;
	hops[0].exp_time = 63;
	hops[0].cons_egress = 11;
	hops[1].exp_time = 63;
	hops[1].cons_ingress = 12;

	std::vector<std::uint8_t> raw(scion::kMetaLen + scion::kInfoLen + 2 * scion::kHopLen);
	REQUIRE(scion::path_serialize(hdr, std::span<const scion::InfoField>(&info, 1), hops, raw) == 0);

	path.src = ia;
	path.dst = ia;
	path.path_type = scion::PathType::Scion;
	path.raw_path = raw;
	std::memcpy(&path.underlay_next_hop.addr, &next_hop, sizeof(next_hop));
	path.underlay_next_hop.addrlen = sizeof(next_hop);
	path.underlay_next_hop.addr_family = SCION_AF_INET;
}

// A traceroute as the command does it, with a socket that plays the border router.
TEST_CASE_FIXTURE(SocketFixture, "socket: socket_traceroute_with_router_alert")
{
	scion::Socket *tracer = open_socket(SCION_SOCK_RAW, SCION_PROTO_SCMP);
	scion::Socket *router = open_socket(SCION_SOCK_RAW, SCION_PROTO_SCMP);
	bind_loopback(tracer);
	bind_loopback(router);
	sockaddr_in tracer_addr = bound_address(tracer);
	sockaddr_in router_addr = bound_address(router);
	set_receive_timeout(tracer, 1000);
	set_receive_timeout(router, 1000);

	scion_ia ia = local_ia();
	scion::Path path;
	init_two_hop_path(path, router_addr, ia);
	scion_path *received_path;
	REQUIRE(scion_path_create(&received_path) == 0);

	for (std::size_t interface_index = 0; interface_index < 2; interface_index++) {
		// Request, the router alert is set for one interface
		CHECK(scion_path_set_router_alert(&path, interface_index) == 0);
		scion_scmp_traceroute request{};
		request.type = SCION_SCMP_TYPE_TRACEROUTE_REQUEST;
		request.id = ntohs(tracer_addr.sin_port);
		request.seqno = static_cast<std::uint16_t>(interface_index);
		std::uint8_t buf[SCION_SCMP_TRACEROUTE_LEN];
		CHECK(scion_scmp_traceroute_serialize(&request, buf, sizeof(buf)) == 0);
		CHECK(scion_sendto(tracer, buf, sizeof(buf), 0, as_sockaddr(&router_addr), sizeof(router_addr), ia, &path)
			  == static_cast<ssize_t>(sizeof(buf)));

		// The router sees the request and the path with the flag
		sockaddr_in from;
		socklen_t from_len = sizeof(from);
		CHECK(scion_recvfrom(router, buf, sizeof(buf), 0, as_sockaddr(&from), &from_len, nullptr, received_path)
			  == static_cast<ssize_t>(sizeof(buf)));

		scion_scmp_traceroute received;
		CHECK(scion_scmp_traceroute_deserialize(buf, sizeof(buf), &received) == 0);
		CHECK(received.type == SCION_SCMP_TYPE_TRACEROUTE_REQUEST);
		CHECK(received.id == ntohs(tracer_addr.sin_port));
		CHECK(received.seqno == interface_index);

		scion::PathFields fields;
		REQUIRE(scion::path_deserialize(received_path->raw_path, fields) == 0);
		REQUIRE(fields.num_hf == 2);
		const scion::HopField &first = fields.hop_fields[0];
		const scion::HopField &second = fields.hop_fields[1];
		// Interface 11 is left through the egress interface of the first hop field, 12 is entered through the
		// ingress interface of the second one.
		CHECK(first.egress_router_alert == (interface_index == 0));
		CHECK_FALSE(first.ingress_router_alert);
		CHECK(second.ingress_router_alert == (interface_index == 1));
		CHECK_FALSE(second.egress_router_alert);

		// The router answers, the socket accepts the reply although it does not come from the destination
		scion_scmp_traceroute reply{};
		reply.type = SCION_SCMP_TYPE_TRACEROUTE_REPLY;
		reply.id = received.id;
		reply.seqno = received.seqno;
		reply.ia = ia;
		reply.interface = interface_index == 0 ? 11 : 12;
		CHECK(scion_scmp_traceroute_serialize(&reply, buf, sizeof(buf)) == 0);
		CHECK(scion_sendto(router, buf, sizeof(buf), 0, as_sockaddr(&tracer_addr), sizeof(tracer_addr), ia, nullptr)
			  == static_cast<ssize_t>(sizeof(buf)));

		from_len = sizeof(from);
		CHECK(scion_recvfrom(tracer, buf, sizeof(buf), 0, as_sockaddr(&from), &from_len, nullptr, nullptr)
			  == static_cast<ssize_t>(sizeof(buf)));
		CHECK(scion_scmp_traceroute_deserialize(buf, sizeof(buf), &received) == 0);
		CHECK(received.type == SCION_SCMP_TYPE_TRACEROUTE_REPLY);
		CHECK(received.seqno == interface_index);
		CHECK(received.ia == ia);
		CHECK(received.interface == (interface_index == 0 ? 11u : 12u));
		CHECK(ntohl(from.sin_addr.s_addr) == INADDR_LOOPBACK);
	}

	scion_path_free(received_path);
}

// The buffers of a message are sent from where they are, in one packet.
TEST_CASE_FIXTURE(SocketFixture, "socket: socket_sendmsg_gathers_the_buffers")
{
	scion::Socket *sender = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	scion::Socket *receiver = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(receiver);
	sockaddr_in receiver_addr = bound_address(receiver);

	char first[] = "he";
	char empty[] = "";
	char last[] = "llo";
	iovec iov[] = { { first, 2 }, { empty, 0 }, { last, 3 } };
	msghdr msg{};
	msg.msg_name = &receiver_addr;
	msg.msg_namelen = sizeof(receiver_addr);
	msg.msg_iov = iov;
	msg.msg_iovlen = 3;
	CHECK(scion_sendmsg(sender, &msg, 0, local_ia(), nullptr) == 5);

	char buf[16] = { 0 };
	CHECK(scion_recv(receiver, buf, sizeof(buf), 0) == 5);
	CHECK(std::memcmp(buf, "hello", 5) == 0);
}

TEST_CASE_FIXTURE(SocketFixture, "socket: socket_sendmsg_too_many_buffers")
{
	scion::Socket *sender = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	sockaddr_in dst = loopback_addr(30000);

	char data[] = "x";
	// More buffers than a message can have
	std::array<iovec, SCION_IOV_MAX + 1> iov;
	iov.fill(iovec{ data, 0 });
	msghdr msg{};
	msg.msg_name = &dst;
	msg.msg_namelen = sizeof(dst);
	msg.msg_iov = iov.data();
	msg.msg_iovlen = iov.size();
	CHECK(scion_sendmsg(sender, &msg, 0, local_ia(), nullptr) == SCION_ERR_MSG_TOO_LARGE);
}

#ifdef __linux__
TEST_CASE_FIXTURE(SocketFixture, "socket: socket_receive_no_control_messages")
{
	scion::Socket *sender = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	scion::Socket *receiver = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(sender);
	bind_loopback(receiver);
	sockaddr_in receiver_addr = bound_address(receiver);
	set_receive_timeout(receiver, 1000);

	CHECK(scion_sendto(sender, "x", 1, 0, as_sockaddr(&receiver_addr), sizeof(receiver_addr), local_ia(), nullptr) == 1);

	char buf[16];
	ControlBuffer control;
	iovec iov{};
	iov.iov_base = buf;
	iov.iov_len = sizeof(buf);
	msghdr msg{};
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	msg.msg_control = control.buf;
	msg.msg_controllen = sizeof(control.buf);
	CHECK(scion_recvmsg(receiver, &msg, 0, nullptr, nullptr) == 1);
	CHECK(msg.msg_controllen == 0);
}

// Finds the timestamps in the control messages of a received message.
scm_timestamping find_timestamps(msghdr *msg)
{
	for (cmsghdr *cmsg = CMSG_FIRSTHDR(msg); cmsg != nullptr; cmsg = CMSG_NXTHDR(msg, cmsg)) {
		if (cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SCM_TIMESTAMPING) {
			scm_timestamping timestamps;
			REQUIRE(cmsg->cmsg_len >= CMSG_LEN(sizeof(timestamps)));
			std::memcpy(&timestamps, CMSG_DATA(cmsg), sizeof(timestamps));
			return timestamps;
		}
	}

	FAIL("no SCM_TIMESTAMPING control message");
	return scm_timestamping{};
}

TEST_CASE_FIXTURE(SocketFixture, "socket: socket_receive_error_queue")
{
	scion::Socket *sender = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	scion::Socket *receiver = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(sender);
	bind_loopback(receiver);
	sockaddr_in receiver_addr = bound_address(receiver);
	set_receive_timeout(sender, 1000);

	int timestamping = SOF_TIMESTAMPING_TX_SOFTWARE | SOF_TIMESTAMPING_SOFTWARE;
	CHECK(scion_setsockopt(sender, SOL_SOCKET, SO_TIMESTAMPING, &timestamping, sizeof(timestamping)) == 0);

	CHECK(scion_sendto(sender, "x", 1, 0, as_sockaddr(&receiver_addr), sizeof(receiver_addr), local_ia(), nullptr) == 1);

	// The buffer has room for the timestamp only, the error message that comes with it is cut off.
	ControlBuffer control;
	msghdr msg{};
	msg.msg_control = control.buf;
	msg.msg_controllen = sizeof(control.buf);
	CHECK(scion_recvmsg(sender, &msg, MSG_ERRQUEUE, nullptr, nullptr) == 0);

	scm_timestamping timestamps = find_timestamps(&msg);
	CHECK(timestamps.ts[0].tv_sec > 0);
}

TEST_CASE_FIXTURE(SocketFixture, "socket: socket_send_control_message")
{
	scion::Socket *sender = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	scion::Socket *receiver = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(sender);
	bind_loopback(receiver);
	sockaddr_in receiver_addr = bound_address(receiver);

	// The control messages of the underlying socket have no meaning for a SCION socket.
	union {
		char buf[CMSG_SPACE(sizeof(int))];
		cmsghdr align;
	} control;
	char data[] = "x";
	iovec iov{};
	iov.iov_base = data;
	iov.iov_len = 1;
	msghdr msg{};
	msg.msg_name = &receiver_addr;
	msg.msg_namelen = sizeof(receiver_addr);
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	msg.msg_control = control.buf;
	msg.msg_controllen = sizeof(control.buf);
	int tos = 0;
	cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
	cmsg->cmsg_level = IPPROTO_IP;
	cmsg->cmsg_type = IP_TOS;
	cmsg->cmsg_len = CMSG_LEN(sizeof(tos));
	std::memcpy(CMSG_DATA(cmsg), &tos, sizeof(tos));

	CHECK(scion_sendmsg(sender, &msg, 0, local_ia(), nullptr) == SCION_ERR_CONTROL_MSG_NOT_IMPLEMENTED);
}

// Receives a packet with the options for the control messages of the underlying socket set on the receiver.
void receive_with_control_messages(SocketFixture &fixture, int timestamping, msghdr *msg, iovec *iov, char *buf,
	std::size_t buf_len, char *control, std::size_t control_len)
{
	scion::Socket *sender = fixture.open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	scion::Socket *receiver = fixture.open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(sender);
	bind_loopback(receiver);
	set_receive_timeout(receiver, 1000);
	sockaddr_in receiver_addr = bound_address(receiver);

	// The underlying socket returns the destination address of the packet in a control message.
	int on = 1;
	REQUIRE(scion_setsockopt(receiver, IPPROTO_IP, IP_PKTINFO, &on, sizeof(on)) == 0);
	if (timestamping != 0) {
		REQUIRE(scion_setsockopt(receiver, SOL_SOCKET, SO_TIMESTAMPING, &timestamping, sizeof(timestamping)) == 0);
		wait_for_kernel_timestamping();
	}

	REQUIRE(scion_sendto(sender, "x", 1, 0, as_sockaddr(&receiver_addr), sizeof(receiver_addr), fixture.local_ia(),
				nullptr)
			== 1);

	*iov = iovec{};
	iov->iov_base = buf;
	iov->iov_len = buf_len;
	*msg = msghdr{};
	msg->msg_iov = iov;
	msg->msg_iovlen = 1;
	msg->msg_control = control;
	msg->msg_controllen = control_len;
	REQUIRE(scion_recvmsg(receiver, msg, 0, nullptr, nullptr) == 1);
}

TEST_CASE_FIXTURE(SocketFixture, "socket: socket_receive_drops_control_messages")
{
	msghdr msg;
	iovec iov;
	char buf[16];
	union {
		char buf[256];
		cmsghdr align;
	} control;
	receive_with_control_messages(*this, 0, &msg, &iov, buf, sizeof(buf), control.buf, sizeof(control.buf));

	CHECK(msg.msg_controllen == 0);
}

TEST_CASE_FIXTURE(SocketFixture, "socket: socket_receive_keeps_the_timestamps")
{
	msghdr msg;
	iovec iov;
	char buf[16];
	union {
		char buf[256];
		cmsghdr align;
	} control;
	receive_with_control_messages(*this, SOF_TIMESTAMPING_SOFTWARE | SOF_TIMESTAMPING_RX_SOFTWARE, &msg, &iov, buf,
		sizeof(buf), control.buf, sizeof(control.buf));

	// The timestamps are the only control message that remains.
	CHECK(msg.msg_controllen == CMSG_SPACE(sizeof(scm_timestamping)));
	cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
	REQUIRE(cmsg != nullptr);
	CHECK(cmsg->cmsg_level == SOL_SOCKET);
	CHECK(cmsg->cmsg_type == SCM_TIMESTAMPING);
	CHECK(CMSG_NXTHDR(&msg, cmsg) == nullptr);
}

TEST_CASE_FIXTURE(SocketFixture, "socket: socket_receive_empty_error_queue")
{
	scion::Socket *sock = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(sock);

	ControlBuffer control;
	msghdr msg{};
	msg.msg_control = control.buf;
	msg.msg_controllen = sizeof(control.buf);
	CHECK(scion_recvmsg(sock, &msg, MSG_ERRQUEUE | MSG_DONTWAIT, nullptr, nullptr) == SCION_ERR_WOULD_BLOCK);
}
#endif

int count_open_file_descriptors()
{
	int count = 0;
	for (int fd = 0; fd < 1024; fd++) {
		if (fcntl(fd, F_GETFD) != -1) {
			count++;
		}
	}
	return count;
}

TEST_CASE_FIXTURE(SocketFixture, "socket: socket_creation_failure_does_not_leak_the_descriptor")
{
	// Without a border router, scion_socket fails after it has created the underlying socket.
	topology.border_routers.clear();

	int open_before = count_open_file_descriptors();
	scion::Socket *sock;
	CHECK(scion_socket(&sock, SCION_AF_INET, SCION_SOCK_DGRAM, SCION_PROTO_UDP, &network) == SCION_ERR_TOPOLOGY_INVALID);
	CHECK(count_open_file_descriptors() == open_before);
}

// A SCION packet with an empty path, a UDP next header and a 3 byte payload.
// clang-format off
const std::uint8_t well_formed_packet[] = {
	0x00, 0x00, 0x00, 0x01, 0x11, 0x09, 0x00, 0x03,
	0x00, 0x00, 0x00, 0x00,
	0x00, 0x01, 0xff, 0x00, 0x00, 0x00, 0x01, 0x21,
	0x00, 0x02, 0xff, 0x00, 0x00, 0x00, 0x02, 0x21,
	0x7f, 0x00, 0x00, 0x01, 0x7f, 0x00, 0x00, 0x01,
	0x61, 0x62, 0x63,
};
// clang-format on

constexpr std::size_t kWellFormedHdrLen = 36;

// Sends raw bytes to the underlying socket, as any host that can reach the port could.
void inject_packet(const sockaddr_in &to, const std::uint8_t *packet, std::size_t length)
{
	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	REQUIRE(fd >= 0);
	ssize_t sent = sendto(fd, packet, length, 0, reinterpret_cast<const sockaddr *>(&to), sizeof(to));
	close(fd);
	CHECK(sent == static_cast<ssize_t>(length));
}

// Adds the message of a raw packet, with its checksum, to the checksum. The result is 0 if the checksum is correct.
std::uint16_t verify_checksum(const std::uint8_t *buf, std::size_t len)
{
	auto packet = scion::packet_deserialize({ buf, len });
	REQUIRE(packet.has_value());
	CHECK(len == scion::packet_len(*packet));

	scion::Checksum checksum = scion::checksum_init(*packet, packet->payload_len, packet->next_hdr);
	scion::checksum_add(checksum, { packet->payload, packet->payload_len });
	return scion::checksum_finish(checksum);
}

// Sets the checksum of a raw packet that a test changed, so that only the change makes it invalid.
void refresh_checksum(std::uint8_t *buf, std::size_t len)
{
	auto packet = scion::packet_deserialize({ buf, len });
	REQUIRE(packet.has_value());
	std::uint8_t *checksum_field
		= buf + scion::packet_hdr_len(*packet) + (packet->next_hdr == SCION_PROTO_UDP ? 6 : 2);
	scion::store_be16(checksum_field, 0);

	scion::Checksum checksum = scion::checksum_init(*packet, packet->payload_len, packet->next_hdr);
	scion::checksum_add(checksum, { packet->payload, packet->payload_len });
	scion::store_be16(checksum_field, scion::checksum_finish(checksum));
}

TEST_CASE_FIXTURE(SocketFixture, "socket: socket_connected_ignores_other_ases")
{
	scion::Socket *peer = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	scion::Socket *receiver = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(peer);
	bind_loopback(receiver);
	sockaddr_in peer_addr = bound_address(peer);
	sockaddr_in receiver_addr = bound_address(receiver);
	const scion_ia ia = local_ia();
	set_receive_timeout(receiver, 100);
	CHECK(scion_connect(receiver, as_sockaddr(&peer_addr), sizeof(peer_addr), ia) == 0);

	// Capture a valid packet so that only the source IA differs in the rejected packet.
	CHECK(scion_sendto(peer, "peer", 4, 0, as_sockaddr(&receiver_addr), sizeof(receiver_addr), ia, nullptr) == 4);
	std::uint8_t packet[128];
	const ssize_t length = recv(receiver->socket_fd, packet, sizeof(packet), 0);
	REQUIRE(length >= static_cast<ssize_t>(kWellFormedHdrLen));
	scion::store_be64(packet + scion::kCmnHdrLen + scion::kIaBytes, ia + 1);
	refresh_checksum(packet, static_cast<std::size_t>(length));
	inject_packet(receiver_addr, packet, static_cast<std::size_t>(length));

	CHECK(scion_sendto(peer, "peer", 4, 0, as_sockaddr(&receiver_addr), sizeof(receiver_addr), ia, nullptr) == 4);
	char buf[16];
	scion_ia src_ia = 0;
	CHECK(scion_recvfrom(receiver, buf, sizeof(buf), 0, nullptr, nullptr, &src_ia, nullptr) == 4);
	CHECK(src_ia == ia);
	CHECK(std::memcmp(buf, "peer", 4) == 0);
	CHECK(scion_recv(receiver, buf, sizeof(buf), MSG_DONTWAIT) == SCION_ERR_WOULD_BLOCK);
}

TEST_CASE_FIXTURE(SocketFixture, "socket: socket_receive_skips_malformed_packets")
{
	scion::Socket *sender = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	scion::Socket *receiver = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(sender);
	bind_loopback(receiver);
	sockaddr_in receiver_addr = bound_address(receiver);
	set_receive_timeout(receiver, 100);

	// Shorter than the common header.
	inject_packet(receiver_addr, well_formed_packet, 5);

	// The address header is cut off.
	inject_packet(receiver_addr, well_formed_packet, 27);

	// The payload is shorter than announced.
	inject_packet(receiver_addr, well_formed_packet, sizeof(well_formed_packet) - 1);

	// The hdr_len is shorter than the headers.
	std::uint8_t bad_hdr_len[sizeof(well_formed_packet)];
	std::memcpy(bad_hdr_len, well_formed_packet, sizeof(bad_hdr_len));
	bad_hdr_len[5] = (kWellFormedHdrLen - 4) / 4;
	inject_packet(receiver_addr, bad_hdr_len, sizeof(bad_hdr_len));

	// An empty path with a path header.
	std::uint8_t extra_path_header[sizeof(well_formed_packet) + 4];
	std::memcpy(extra_path_header, well_formed_packet, kWellFormedHdrLen);
	extra_path_header[5] = (kWellFormedHdrLen + 4) / 4;
	std::memset(&extra_path_header[kWellFormedHdrLen], 0xff, 4);
	std::memcpy(&extra_path_header[kWellFormedHdrLen + 4], "abc", 3);
	inject_packet(receiver_addr, extra_path_header, sizeof(extra_path_header));

	// All of them are skipped.
	char buf[16];
	CHECK(scion_recv(receiver, buf, sizeof(buf), 0) == SCION_ERR_WOULD_BLOCK);

	// The socket keeps working.
	CHECK(scion_sendto(sender, "ok", 2, 0, as_sockaddr(&receiver_addr), sizeof(receiver_addr), local_ia(), nullptr) == 2);
	CHECK(scion_recv(receiver, buf, sizeof(buf), 0) == 2);
	CHECK(std::memcmp(buf, "ok", 2) == 0);
}

TEST_CASE_FIXTURE(SocketFixture, "socket: socket_peek_skips_ignored_packets")
{
	scion::Socket *peer = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	scion::Socket *stranger = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	scion::Socket *generator = open_socket(SCION_SOCK_RAW, SCION_PROTO_SCMP);
	scion::Socket *receiver = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(peer);
	bind_loopback(stranger);
	bind_loopback(generator);
	bind_loopback(receiver);
	sockaddr_in peer_addr = bound_address(peer);
	sockaddr_in receiver_addr = bound_address(receiver);
	const scion_ia ia = local_ia();
	set_receive_timeout(receiver, 100);
	CHECK(scion_connect(receiver, as_sockaddr(&peer_addr), sizeof(peer_addr), ia) == 0);
	ScmpErrorRecord record{};
	scion_scmp_error_handler handler{};
	handler.fn = record_scmp_error;
	handler.ctx = &record;
	CHECK(scion_setsockerrhandler(receiver, &handler) == 0);

	// A malformed packet, a packet from another sender and an SCMP error are ignored.
	inject_packet(receiver_addr, well_formed_packet, 5);
	CHECK(scion_sendto(stranger, "other", 5, 0, as_sockaddr(&receiver_addr), sizeof(receiver_addr), ia, nullptr) == 5);

	// A destination unreachable error with a 2 byte quoted packet.
	const std::uint8_t error[] = { 0x01, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xaa, 0xbb };
	CHECK(scion_sendto(generator, error, sizeof(error), 0, as_sockaddr(&receiver_addr), sizeof(receiver_addr), ia,
			  nullptr)
		  == static_cast<ssize_t>(sizeof(error)));
	CHECK(scion_sendto(peer, "peer", 4, 0, as_sockaddr(&receiver_addr), sizeof(receiver_addr), ia, nullptr) == 4);

	// Peeking skips the ignored packets and leaves the packet of the peer queued.
	char buf[16];
	CHECK(scion_recv(receiver, buf, sizeof(buf), MSG_PEEK | MSG_DONTWAIT) == 4);
	CHECK(std::memcmp(buf, "peer", 4) == 0);
	CHECK(scion_recv(receiver, buf, sizeof(buf), MSG_PEEK) == 4);
	CHECK(std::memcmp(buf, "peer", 4) == 0);
	CHECK(scion_recv(receiver, buf, sizeof(buf), 0) == 4);
	CHECK(std::memcmp(buf, "peer", 4) == 0);
	CHECK(record.calls == 1);

	// Peeking at only ignored packets consumes them.
	inject_packet(receiver_addr, well_formed_packet, 5);
	CHECK(scion_sendto(generator, error, sizeof(error), 0, as_sockaddr(&receiver_addr), sizeof(receiver_addr), ia,
			  nullptr)
		  == static_cast<ssize_t>(sizeof(error)));
	CHECK(scion_recv(receiver, buf, sizeof(buf), MSG_PEEK) == SCION_ERR_WOULD_BLOCK);
	CHECK(scion_recv(receiver, buf, sizeof(buf), MSG_DONTWAIT) == SCION_ERR_WOULD_BLOCK);
	CHECK(record.calls == 2);
}

// Captures a packet from a sender to a receiver at the underlying socket of the receiver.
std::size_t capture_packet(scion::Socket *sender, scion::Socket *receiver, const char *data, scion_ia dst_ia,
	std::uint8_t *packet, std::size_t packet_len)
{
	sockaddr_in receiver_addr = bound_address(receiver);
	const std::size_t data_len = std::strlen(data);
	CHECK(scion_sendto(sender, data, data_len, 0, as_sockaddr(&receiver_addr), sizeof(receiver_addr), dst_ia, nullptr)
		== static_cast<ssize_t>(data_len));
	const ssize_t length = recv(receiver->socket_fd, packet, packet_len, 0);
	REQUIRE(length >= static_cast<ssize_t>(kWellFormedHdrLen));
	return static_cast<std::size_t>(length);
}

// Injects changed packets, then sends a valid one, which is the only one that is received.
void assert_only_valid_packet_received(scion::Socket *sender, scion::Socket *receiver, scion_ia local_ia)
{
	sockaddr_in receiver_addr = bound_address(receiver);
	CHECK(scion_sendto(sender, "ok", 2, 0, as_sockaddr(&receiver_addr), sizeof(receiver_addr), local_ia, nullptr) == 2);
	char buf[16];
	CHECK(scion_recv(receiver, buf, sizeof(buf), 0) == 2);
	CHECK(std::memcmp(buf, "ok", 2) == 0);
	CHECK(scion_recv(receiver, buf, sizeof(buf), MSG_DONTWAIT) == SCION_ERR_WOULD_BLOCK);
}

TEST_CASE_FIXTURE(SocketFixture, "socket: socket_udp_checksum_is_sent")
{
	scion::Socket *sender = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	scion::Socket *receiver = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(sender);
	bind_loopback(receiver);
	set_receive_timeout(receiver, 1000);

	// Odd and even lengths
	const char *data[] = { "", "a", "hello", "hello!" };
	for (const char *d : data) {
		std::uint8_t packet[128];
		const std::size_t length = capture_packet(sender, receiver, d, local_ia(), packet, sizeof(packet));
		CHECK(verify_checksum(packet, length) == 0);
	}
}

TEST_CASE_FIXTURE(SocketFixture, "socket: socket_udp_checksum_of_several_buffers")
{
	scion::Socket *sender = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	scion::Socket *receiver = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(receiver);
	sockaddr_in receiver_addr = bound_address(receiver);
	set_receive_timeout(receiver, 1000);

	char first[] = "hel";
	char last[] = "lo!";
	iovec iov[] = { { first, 3 }, { last, 3 } };
	msghdr msg{};
	msg.msg_name = &receiver_addr;
	msg.msg_namelen = sizeof(receiver_addr);
	msg.msg_iov = iov;
	msg.msg_iovlen = 2;
	CHECK(scion_sendmsg(sender, &msg, 0, local_ia(), nullptr) == 6);

	std::uint8_t packet[128];
	const ssize_t length = recv(receiver->socket_fd, packet, sizeof(packet), 0);
	REQUIRE(length > 0);
	CHECK(verify_checksum(packet, static_cast<std::size_t>(length)) == 0);
}

// The checksum of an SCMP message is in the buffers of the caller, which are not changed. The header of the message
// can be split over them.
TEST_CASE_FIXTURE(SocketFixture, "socket: socket_scmp_checksum_is_sent")
{
	scion::Socket *sender = open_socket(SCION_SOCK_RAW, SCION_PROTO_SCMP);
	scion::Socket *receiver = open_socket(SCION_SOCK_RAW, SCION_PROTO_SCMP);
	bind_loopback(sender);
	bind_loopback(receiver);
	sockaddr_in receiver_addr = bound_address(receiver);
	set_receive_timeout(receiver, 1000);

	const std::uint8_t data[] = { 1, 2, 3 };
	scion_scmp_echo echo{};
	echo.type = SCION_SCMP_TYPE_ECHO_REQUEST;
	echo.id = 7;
	echo.seqno = 3;
	echo.data = data;
	echo.data_length = sizeof(data);
	std::vector<std::uint8_t> request(scion_scmp_echo_len(&echo));
	CHECK(scion_scmp_echo_serialize(&echo, request.data(), static_cast<std::uint16_t>(request.size())) == 0);
	request[2] = 0xde;
	request[3] = 0xad;
	const std::vector<std::uint8_t> original = request;

	iovec iov[] = { { request.data(), 1 }, { request.data() + 1, 0 }, { request.data() + 1, 2 },
		{ request.data() + 3, request.size() - 3 } };
	msghdr msg{};
	msg.msg_name = &receiver_addr;
	msg.msg_namelen = sizeof(receiver_addr);
	msg.msg_iov = iov;
	msg.msg_iovlen = 4;
	CHECK(scion_sendmsg(sender, &msg, 0, local_ia(), nullptr) == static_cast<ssize_t>(request.size()));
	CHECK(request == original);

	std::uint8_t packet[128];
	const ssize_t length = recv(receiver->socket_fd, packet, sizeof(packet), 0);
	REQUIRE(length > static_cast<ssize_t>(request.size()));
	CHECK(verify_checksum(packet, static_cast<std::size_t>(length)) == 0);

	// Only the checksum differs from the message of the caller
	const std::uint8_t *message = packet + length - static_cast<ssize_t>(request.size());
	CHECK(std::memcmp(message, request.data(), 2) == 0);
	CHECK(std::memcmp(message + 4, request.data() + 4, request.size() - 4) == 0);
}

TEST_CASE_FIXTURE(SocketFixture, "socket: socket_scmp_message_shorter_than_header")
{
	scion::Socket *sender = open_socket(SCION_SOCK_RAW, SCION_PROTO_SCMP);
	scion::Socket *receiver = open_socket(SCION_SOCK_RAW, SCION_PROTO_SCMP);
	bind_loopback(receiver);
	sockaddr_in receiver_addr = bound_address(receiver);

	const std::uint8_t message[] = { 0x80, 0x00, 0x00 };
	CHECK(scion_sendto(sender, message, sizeof(message), 0, as_sockaddr(&receiver_addr), sizeof(receiver_addr),
			  local_ia(), nullptr)
		== SCION_ERR_PACKET_FIELD_INVALID);
}

TEST_CASE_FIXTURE(SocketFixture, "socket: socket_ignores_wrong_checksums")
{
	scion::Socket *sender = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	scion::Socket *receiver = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(sender);
	bind_loopback(receiver);
	sockaddr_in receiver_addr = bound_address(receiver);
	const scion_ia ia = local_ia();
	set_receive_timeout(receiver, 1000);

	std::uint8_t packet[128];
	const std::size_t length = capture_packet(sender, receiver, "data", ia, packet, sizeof(packet));

	// A changed byte of the data
	std::uint8_t changed[sizeof(packet)];
	std::memcpy(changed, packet, length);
	changed[length - 1] ^= 0x01;
	inject_packet(receiver_addr, changed, length);

	// No checksum, as earlier versions sent. It is in the UDP header, before the 4 bytes of data.
	std::memcpy(changed, packet, length);
	scion::store_be16(changed + length - 4 - scion::kUdpHdrLen + 6, 0);
	inject_packet(receiver_addr, changed, length);

	assert_only_valid_packet_received(sender, receiver, ia);
}

// An SCMP error with a wrong checksum does not reach the handler.
TEST_CASE_FIXTURE(SocketFixture, "socket: socket_ignores_wrong_scmp_checksums")
{
	scion::Socket *generator = open_socket(SCION_SOCK_RAW, SCION_PROTO_SCMP);
	scion::Socket *sock = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(generator);
	bind_loopback(sock);
	sockaddr_in sock_addr = bound_address(sock);
	set_receive_timeout(sock, 1000);

	ScmpErrorRecord record{};
	scion_scmp_error_handler handler{};
	handler.fn = record_scmp_error;
	handler.ctx = &record;
	CHECK(scion_setsockerrhandler(sock, &handler) == 0);

	const std::uint8_t error[] = { 0x01, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xaa, 0xbb };
	CHECK(scion_sendto(generator, error, sizeof(error), 0, as_sockaddr(&sock_addr), sizeof(sock_addr), local_ia(),
			  nullptr)
		== static_cast<ssize_t>(sizeof(error)));
	std::uint8_t packet[128];
	const ssize_t length = recv(sock->socket_fd, packet, sizeof(packet), 0);
	REQUIRE(length > 0);
	packet[length - 1] ^= 0x01;
	inject_packet(sock_addr, packet, static_cast<std::size_t>(length));

	char buf[16];
	CHECK(scion_recv(sock, buf, sizeof(buf), MSG_DONTWAIT) == SCION_ERR_WOULD_BLOCK);
	CHECK(record.calls == 0);
}

TEST_CASE_FIXTURE(SocketFixture, "socket: socket_ignores_other_destination_ases")
{
	scion::Socket *sender = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	scion::Socket *receiver = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(sender);
	bind_loopback(receiver);
	sockaddr_in receiver_addr = bound_address(receiver);
	const scion_ia ia = local_ia();
	set_receive_timeout(receiver, 1000);

	std::uint8_t packet[128];
	const std::size_t length = capture_packet(sender, receiver, "data", ia, packet, sizeof(packet));
	scion::store_be64(packet + scion::kCmnHdrLen, ia + 1);
	refresh_checksum(packet, length);
	CHECK(verify_checksum(packet, length) == 0);
	inject_packet(receiver_addr, packet, length);

	assert_only_valid_packet_received(sender, receiver, ia);
}

TEST_CASE_FIXTURE(SocketFixture, "socket: socket_ignores_unknown_versions")
{
	scion::Socket *sender = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	scion::Socket *receiver = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(sender);
	bind_loopback(receiver);
	sockaddr_in receiver_addr = bound_address(receiver);
	const scion_ia ia = local_ia();
	set_receive_timeout(receiver, 1000);

	// The version is not covered by the checksum
	std::uint8_t packet[128];
	const std::size_t length = capture_packet(sender, receiver, "data", ia, packet, sizeof(packet));
	packet[0] |= 0x10;
	inject_packet(receiver_addr, packet, length);

	assert_only_valid_packet_received(sender, receiver, ia);
}

struct RecordingCtx {
	int calls = 0;
	const scion_path *last_current = nullptr;
	scion_path *last_chosen = nullptr;
	bool no_path = false;
};

scion_path *recording_select(scion_path_collection *paths, const scion_path *current, void *ctx)
{
	auto *state = static_cast<RecordingCtx *>(ctx);
	state->calls++;
	state->last_current = current;
	state->last_chosen = state->no_path ? nullptr : scion_path_collection_first(paths);
	return state->last_chosen;
}

// A client that is connected to a server in the local AS.
scion::Socket *connect_to_server(SocketFixture &fixture, scion::Socket **server, sockaddr_in *server_addr)
{
	scion::Socket *client = fixture.open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	*server = fixture.open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(*server);
	*server_addr = bound_address(*server);
	set_receive_timeout(*server, 1000);

	REQUIRE(scion_connect(client, as_sockaddr(server_addr), sizeof(*server_addr), fixture.local_ia()) == 0);
	return client;
}

void check_received(scion::Socket *server, const char *message)
{
	char buf[16] = { 0 };
	CHECK(scion_recv(server, buf, sizeof(buf), 0) == static_cast<ssize_t>(std::strlen(message)));
	CHECK(std::memcmp(buf, message, std::strlen(message)) == 0);
}

scion_selector make_selector(RecordingCtx *ctx)
{
	scion_selector selector{};
	selector.fn = recording_select;
	selector.ctx = ctx;
	return selector;
}

TEST_CASE_FIXTURE(SocketFixture, "socket: socket_selector_is_asked_for_every_packet")
{
	scion::Socket *server;
	sockaddr_in server_addr;
	scion::Socket *client = connect_to_server(*this, &server, &server_addr);

	RecordingCtx ctx;
	scion_selector selector = make_selector(&ctx);
	CHECK(scion_setsockselector(client, &selector) == 0);
	CHECK(ctx.calls == 0);

	CHECK(scion_send(client, "one", 3, 0) == 3);
	check_received(server, "one");
	CHECK(ctx.calls == 1);
	CHECK(ctx.last_current == nullptr);
	scion_path *first = ctx.last_chosen;
	CHECK(first != nullptr);

	// The selector gets the path of the previous packet
	CHECK(scion_send(client, "two", 3, 0) == 3);
	check_received(server, "two");
	CHECK(ctx.calls == 2);
	CHECK(ctx.last_current == first);
}

TEST_CASE_FIXTURE(SocketFixture, "socket: socket_selector_without_a_path")
{
	scion::Socket *server;
	sockaddr_in server_addr;
	scion::Socket *client = connect_to_server(*this, &server, &server_addr);

	RecordingCtx ctx;
	ctx.no_path = true;
	scion_selector selector = make_selector(&ctx);
	CHECK(scion_setsockselector(client, &selector) == 0);

	CHECK(scion_send(client, "one", 3, 0) == SCION_ERR_NO_PATHS);
}

TEST_CASE_FIXTURE(SocketFixture, "socket: socket_selector_before_the_connection")
{
	scion::Socket *client = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	scion::Socket *server = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(server);
	sockaddr_in server_addr = bound_address(server);
	set_receive_timeout(server, 1000);

	RecordingCtx ctx;
	scion_selector selector = make_selector(&ctx);
	CHECK(scion_setsockselector(client, &selector) == 0);
	CHECK(scion_connect(client, as_sockaddr(&server_addr), sizeof(server_addr), local_ia()) == 0);

	CHECK(scion_send(client, "one", 3, 0) == 3);
	check_received(server, "one");
	CHECK(ctx.calls == 1);
}

TEST_CASE_FIXTURE(SocketFixture, "socket: socket_scmp_error_marks_the_paths_as_down")
{
	scion::Socket *generator = open_socket(SCION_SOCK_RAW, SCION_PROTO_SCMP);
	bind_loopback(generator);
	scion::Socket *server;
	sockaddr_in server_addr;
	scion::Socket *client = connect_to_server(*this, &server, &server_addr);
	sockaddr_in client_addr = bound_address(client);
	set_receive_timeout(client, 100);

	// The path of the local AS has no interfaces, so it gets some
	scion_path *path = scion_path_collection_first(client->paths.get());
	REQUIRE(path != nullptr);
	CHECK(path->metadata == nullptr);
	path->metadata = std::make_unique<scion::PathMetadata>();
	scion_path_interface interface{};
	interface.ia = local_ia();
	interface.id = 4;
	path->metadata->interfaces.push_back(interface);
	interface.id = 5;
	path->metadata->interfaces.push_back(interface);
	CHECK_FALSE(scion_path_is_down(path));

	scion_scmp_error error{};
	error.type = SCION_SCMP_TYPE_EXTERNAL_INTERFACE_DOWN;
	error.info.external_interface_down.ia = local_ia();
	error.info.external_interface_down.interface = 5;
	std::uint8_t message[64];
	std::size_t message_len = scion::scmp_error_len(error);
	REQUIRE(message_len <= sizeof(message));
	CHECK(scion::scmp_error_serialize(error, message) == 0);
	CHECK(scion_sendto(generator, message, message_len, 0, as_sockaddr(&client_addr), sizeof(client_addr), local_ia(),
			  nullptr)
		  == static_cast<ssize_t>(message_len));

	// There is no callback for SCMP errors, and the buffer is smaller than the error message
	char buf[4];
	CHECK(scion_recv(client, buf, sizeof(buf), 0) == SCION_ERR_WOULD_BLOCK);
	CHECK(scion_path_is_down(path));
}

TEST_CASE_FIXTURE(SocketFixture, "socket: socket_failed_connect_keeps_the_destination")
{
	scion::Socket *server;
	sockaddr_in server_addr;
	scion::Socket *client = connect_to_server(*this, &server, &server_addr);

	// An IPv6 destination in an IPv4 network
	sockaddr_in6 other{};
	other.sin6_family = AF_INET6;
	other.sin6_addr = IN6ADDR_LOOPBACK_INIT;
	other.sin6_port = htons(30000);
	CHECK(scion_connect(client, as_sockaddr(&other), sizeof(other), local_ia()) == SCION_ERR_ADDR_FAMILY_MISMATCH);

	CHECK(scion_send(client, "one", 3, 0) == 3);
	check_received(server, "one");
}

TEST_CASE_FIXTURE(SocketFixture, "socket: socket_selector_replaces_the_selector")
{
	scion::Socket *server;
	sockaddr_in server_addr;
	scion::Socket *client = connect_to_server(*this, &server, &server_addr);

	// The default selector chooses the path of the first packet
	CHECK(scion_send(client, "one", 3, 0) == 3);
	check_received(server, "one");

	RecordingCtx first;
	scion_selector selector = make_selector(&first);
	CHECK(scion_setsockselector(client, &selector) == 0);
	CHECK(scion_send(client, "two", 3, 0) == 3);
	check_received(server, "two");
	CHECK(first.calls == 1);
	CHECK(first.last_current != nullptr);

	// The replaced selector is not called anymore
	RecordingCtx second;
	selector.ctx = &second;
	CHECK(scion_setsockselector(client, &selector) == 0);
	CHECK(scion_send(client, "three", 5, 0) == 5);
	check_received(server, "three");
	CHECK(first.calls == 1);
	CHECK(second.calls == 1);
	CHECK(second.last_current == first.last_chosen);
}

TEST_CASE_FIXTURE(SocketFixture, "socket: socket_selector_survives_a_refresh")
{
	scion::Socket *server;
	sockaddr_in server_addr;
	scion::Socket *client = connect_to_server(*this, &server, &server_addr);

	RecordingCtx ctx;
	scion_selector selector = make_selector(&ctx);
	CHECK(scion_setsockselector(client, &selector) == 0);
	CHECK(scion_send(client, "one", 3, 0) == 3);
	check_received(server, "one");

	// Setting the policy of a connected socket fetches the paths again
	CHECK(scion_setsockpolicy(client, &scion_policy_least_hops) == 0);
	CHECK(scion_send(client, "two", 3, 0) == 3);
	check_received(server, "two");

	// The current path is the same path in the new paths
	CHECK(ctx.calls == 2);
	CHECK(ctx.last_current == scion_path_collection_first(client->paths.get()));
}

TEST_CASE_FIXTURE(SocketFixture, "socket: socket_selector_recovers_from_no_path")
{
	scion::Socket *server;
	sockaddr_in server_addr;
	scion::Socket *client = connect_to_server(*this, &server, &server_addr);

	RecordingCtx ctx;
	ctx.no_path = true;
	scion_selector selector = make_selector(&ctx);
	CHECK(scion_setsockselector(client, &selector) == 0);
	CHECK(scion_send(client, "one", 3, 0) == SCION_ERR_NO_PATHS);

	ctx.no_path = false;
	CHECK(scion_send(client, "two", 3, 0) == 3);
	check_received(server, "two");
	CHECK(ctx.calls == 2);
}

TEST_CASE_FIXTURE(SocketFixture, "socket: socket_selector_not_used_unconnected")
{
	scion::Socket *client = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	scion::Socket *server = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(server);
	sockaddr_in server_addr = bound_address(server);
	set_receive_timeout(server, 1000);

	RecordingCtx ctx;
	scion_selector selector = make_selector(&ctx);
	CHECK(scion_setsockselector(client, &selector) == 0);

	CHECK(scion_sendto(client, "one", 3, 0, as_sockaddr(&server_addr), sizeof(server_addr), local_ia(), nullptr) == 3);
	check_received(server, "one");
	CHECK(ctx.calls == 0);
}

TEST_CASE_FIXTURE(SocketFixture, "socket: socket_selector_not_used_with_path")
{
	scion::Socket *server;
	sockaddr_in server_addr;
	scion::Socket *client = connect_to_server(*this, &server, &server_addr);

	RecordingCtx ctx;
	scion_selector selector = make_selector(&ctx);
	CHECK(scion_setsockselector(client, &selector) == 0);

	// A packet with a path of its own does not need the selector
	scion_path *path = scion_path_collection_first(client->paths.get());
	CHECK(scion_sendto(client, "one", 3, 0, as_sockaddr(&server_addr), sizeof(server_addr), local_ia(), path) == 3);
	check_received(server, "one");
	CHECK(ctx.calls == 0);
}

} // namespace
