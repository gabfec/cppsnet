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

#include "scion/scion.h"
#include "scion/scion_path.h"
#include "scion/scion_policy.h"
#include "scion/scion_selector.h"

#include "data_plane/socket.hpp"

#include <algorithm>
#include <array>
#include <arpa/inet.h>
#include <cassert>
#include <cerrno>
#include <cinttypes>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <memory>
#include <new>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>

#include "common/isd_as.hpp"
#include "common/path_collection.hpp"
#include "control_plane/network.hpp"
#include "control_plane/path_collection.hpp"
#include "control_plane/topology.hpp"
#include "data_plane/checksum.hpp"
#include "data_plane/packet.hpp"
#include "data_plane/path.hpp"
#include "data_plane/path_cache.hpp"
#include "data_plane/scmp.hpp"
#include "data_plane/selector.hpp"
#include "data_plane/timestamp.hpp"
#include "data_plane/udp.hpp"
#include "data_plane/underlay.hpp"
#include "util/endian.hpp"

#ifndef MSG_CONFIRM
#define MSG_CONFIRM 0
#endif

#ifndef MSG_MORE
#define MSG_MORE 0
#endif

namespace scion {

namespace {

constexpr int kImplementedSendFlags = MSG_CONFIRM | MSG_DONTWAIT | MSG_MORE;
#ifdef MSG_ERRQUEUE
constexpr int kImplementedRecvFlags = MSG_DONTWAIT | MSG_PEEK | MSG_ERRQUEUE;
#else
constexpr int kImplementedRecvFlags = MSG_DONTWAIT | MSG_PEEK;
#endif
constexpr time_t kPathExpirationThresholdInSeconds = 60;

constexpr int kSockTypeMask = 0xF;

// The text of an errno value of the C library. (Inside namespace scion, strerror alone is the one of the SCION
// errors.)
const char *errno_str(int err)
{
	return ::strerror(err);
}

bool sockaddr_eq(scion_proto protocol, const sockaddr *this_addr, const sockaddr *that_addr)
{
	const bool ignore_port = protocol == SCION_PROTO_SCMP;

	if (this_addr->sa_family != that_addr->sa_family) {
		return false;
	}

	if (this_addr->sa_family == AF_INET) {
		const auto *this_addr_in = reinterpret_cast<const sockaddr_in *>(this_addr);
		const auto *that_addr_in = reinterpret_cast<const sockaddr_in *>(that_addr);

		return (ignore_port || this_addr_in->sin_port == that_addr_in->sin_port)
			   && (std::memcmp(&this_addr_in->sin_addr, &that_addr_in->sin_addr, sizeof(this_addr_in->sin_addr)) == 0);
	}

	if (this_addr->sa_family == AF_INET6) {
		const auto *this_addr_in6 = reinterpret_cast<const sockaddr_in6 *>(this_addr);
		const auto *that_addr_in6 = reinterpret_cast<const sockaddr_in6 *>(that_addr);

		return (ignore_port || this_addr_in6->sin6_port == that_addr_in6->sin6_port)
			   && (std::memcmp(&this_addr_in6->sin6_addr, &that_addr_in6->sin6_addr, sizeof(this_addr_in6->sin6_addr))
				   == 0);
	}

	return false;
}

bool sockaddr_is_any(const sockaddr *addr)
{
	if (addr->sa_family == AF_INET) {
		const auto *addr_in = reinterpret_cast<const sockaddr_in *>(addr);
		return addr_in->sin_addr.s_addr == INADDR_ANY;
	}

	if (addr->sa_family == AF_INET6) {
		const auto *addr_in6 = reinterpret_cast<const sockaddr_in6 *>(addr);
		return IN6_IS_ADDR_UNSPECIFIED(&addr_in6->sin6_addr);
	}

	return false;
}

void sockaddr_copy_port(sockaddr *dst_addr, socklen_t *dst_addr_len, const sockaddr *src_addr, socklen_t src_addr_len)
{
	assert(*dst_addr_len >= src_addr_len);

	*dst_addr_len = src_addr_len;

	if (src_addr->sa_family == AF_INET) {
		const auto *src_addr_in = reinterpret_cast<const sockaddr_in *>(src_addr);
		auto *dst_addr_in = reinterpret_cast<sockaddr_in *>(dst_addr);
		dst_addr_in->sin_port = src_addr_in->sin_port;
	} else if (src_addr->sa_family == AF_INET6) {
		const auto *src_addr_in6 = reinterpret_cast<const sockaddr_in6 *>(src_addr);
		auto *dst_addr_in6 = reinterpret_cast<sockaddr_in6 *>(dst_addr);
		dst_addr_in6->sin6_port = src_addr_in6->sin6_port;
	}
}

void sockaddr_copy_address(
	sockaddr *dst_addr, socklen_t *dst_addr_len, const sockaddr *src_addr, socklen_t src_addr_len)
{
	assert(*dst_addr_len >= src_addr_len);

	*dst_addr_len = src_addr_len;

	if (src_addr->sa_family == AF_INET) {
		const auto *src_addr_in = reinterpret_cast<const sockaddr_in *>(src_addr);
		auto *dst_addr_in = reinterpret_cast<sockaddr_in *>(dst_addr);
		dst_addr_in->sin_family = AF_INET;
		dst_addr_in->sin_addr = src_addr_in->sin_addr;
	} else if (src_addr->sa_family == AF_INET6) {
		const auto *src_addr_in6 = reinterpret_cast<const sockaddr_in6 *>(src_addr);
		auto *dst_addr_in6 = reinterpret_cast<sockaddr_in6 *>(dst_addr);
		dst_addr_in6->sin6_family = AF_INET6;
		dst_addr_in6->sin6_addr = src_addr_in6->sin6_addr;
	}
}

void set_source_address(Socket &socket, const sockaddr *addr, socklen_t addr_len, bool with_port)
{
	if (with_port) {
		socket.src_addr_len = sizeof(socket.src_addr);
		sockaddr_copy_port(reinterpret_cast<sockaddr *>(&socket.src_addr), &socket.src_addr_len, addr, addr_len);
	}

	// Only set the address if it is not the wildcard address
	if (!sockaddr_is_any(addr)) {
		socket.src_addr_len = sizeof(socket.src_addr);
		sockaddr_copy_address(reinterpret_cast<sockaddr *>(&socket.src_addr), &socket.src_addr_len, addr, addr_len);

		socket.is_src_addr_set = true;
	}
}

int get_source_address(const Socket &socket, sockaddr *addr, socklen_t *addr_len)
{
	if (!socket.is_src_addr_set) {
		return SCION_ERR_SRC_ADDR_UNKNOWN;
	}

	sockaddr_copy_address(addr, addr_len, reinterpret_cast<const sockaddr *>(&socket.src_addr), socket.src_addr_len);
	sockaddr_copy_port(addr, addr_len, reinterpret_cast<const sockaddr *>(&socket.src_addr), socket.src_addr_len);
	return 0;
}

bool is_source_address_set(const Socket &socket)
{
	return socket.is_src_addr_set;
}

int bind_if_unbound(Socket &socket)
{
	if (socket.is_bound) {
		return 0;
	}

	if (socket.network == nullptr) {
		return SCION_ERR_NETWORK_UNKNOWN;
	}

	sockaddr_storage addr{};
	socklen_t addr_len;

	if (socket.local_addr_family == SCION_AF_INET) {
		auto *addr_in = reinterpret_cast<sockaddr_in *>(&addr);
		addr_in->sin_family = AF_INET;
		addr_in->sin_addr.s_addr = htonl(INADDR_ANY);
		addr_in->sin_port = htons(0);
		addr_len = sizeof(sockaddr_in);
	} else {
		auto *addr_in6 = reinterpret_cast<sockaddr_in6 *>(&addr);
		addr_in6->sin6_family = AF_INET6;
		addr_in6->sin6_addr = in6addr_any;
		addr_in6->sin6_port = htons(0);
		addr_len = sizeof(sockaddr_in6);
	}

	return socket_bind(socket, reinterpret_cast<const sockaddr *>(&addr), addr_len);
}

// Fetches the paths to a destination and applies the policy of the socket.
Result<std::unique_ptr<PathCollection>> fetch_paths(Socket &socket, scion_ia dst_ia)
{
	assert(socket.network);

	auto paths = path_collection_fetch(*socket.network, dst_ia, socket.debug ? SCION_FETCH_OPT_DEBUG : 0);
	if (!paths) {
		return fail(paths.error());
	}

	socket.policy.fn(paths->get(), socket.policy.ctx);

	return paths;
}

int refresh_connected_paths(Socket &socket)
{
	auto fetched = fetch_paths(socket, socket.dst_ia);
	if (!fetched) {
		return fetched.error();
	}
	std::unique_ptr<PathCollection> new_paths = std::move(*fetched);

	if (new_paths->paths.empty()) {
		return SCION_ERR_NO_PATHS;
	}

	if (new_paths->paths.front()->path_type == PathType::Empty && socket.dst_addr.ss_family != socket.local_addr_family) {
		return SCION_ERR_ADDR_FAMILY_MISMATCH;
	}

	socket.current_path = path_collection_carry_over(*new_paths, socket.paths.get(), socket.current_path);
	socket.paths = std::move(new_paths);

	return 0;
}

ssize_t sendmsg_path(Socket &socket, const msghdr &msg, int flags, scion_path *path)
{
	assert(socket.protocol == SCION_PROTO_UDP || socket.protocol == SCION_PROTO_SCMP);
	assert(path);

	if (path->metadata != nullptr && path->metadata->expiry <= time(nullptr) + kPathExpirationThresholdInSeconds) {
		return SCION_ERR_PATH_EXPIRED;
	}

	// Create the SCION header. The packet has no payload: payload_len only sets the length in the header, the payload
	// is sent from the buffers of the caller, see the vectors of sendmsg below.
	Packet packet;
	packet.version = 0;
	packet.traffic_class = 0;
	packet.flow_id = 1;
	packet.next_hdr = static_cast<std::uint8_t>(socket.protocol);
	packet.dst_ia = path->dst;
	packet.src_ia = path->src;
	packet.path_type = static_cast<std::uint8_t>(path->path_type);
	if (!path->raw_path.empty()) {
		packet.path_hdr = path->raw_path.data();
		packet.path_hdr_len = static_cast<std::uint16_t>(path->raw_path.size());
	}

	// Destination
	const auto *dst_addr = static_cast<const sockaddr *>(msg.msg_name);
	if (dst_addr->sa_family == AF_INET && msg.msg_namelen == sizeof(sockaddr_in)) {
		// IPv4
		packet.dst_addr_type = kAddrTypeT4Ip;
		packet.raw_dst_addr_length = 4;
		const auto *dst_sockaddr = reinterpret_cast<const sockaddr_in *>(dst_addr);
		(void)std::memcpy(packet.raw_dst_addr.data(), &dst_sockaddr->sin_addr.s_addr, packet.raw_dst_addr_length);
	} else if (dst_addr->sa_family == AF_INET6 && msg.msg_namelen == sizeof(sockaddr_in6)) {
		// IPv6
		packet.dst_addr_type = kAddrTypeT16Ip;
		packet.raw_dst_addr_length = 16;
		const auto *dst_sockaddr = reinterpret_cast<const sockaddr_in6 *>(dst_addr);
		(void)std::memcpy(packet.raw_dst_addr.data(), dst_sockaddr->sin6_addr.s6_addr, packet.raw_dst_addr_length);
	} else {
		// Unsupported destination address type
		return SCION_ERR_ADDR_FAMILY_UNKNOWN;
	}

	// Source
	if (!is_source_address_set(socket)) {
		return SCION_ERR_SRC_ADDR_UNKNOWN;
	}

	if (socket.src_addr.ss_family == AF_INET) {
		// IPv4
		packet.src_addr_type = kAddrTypeT4Ip;
		packet.raw_src_addr_length = 4;
		const auto *src_sockaddr = reinterpret_cast<const sockaddr_in *>(&socket.src_addr);
		(void)std::memcpy(packet.raw_src_addr.data(), &src_sockaddr->sin_addr.s_addr, packet.raw_src_addr_length);
	} else if (socket.src_addr.ss_family == AF_INET6) {
		// IPv6
		packet.src_addr_type = kAddrTypeT16Ip;
		packet.raw_src_addr_length = 16;
		const auto *src_sockaddr = reinterpret_cast<const sockaddr_in6 *>(&socket.src_addr);
		(void)std::memcpy(packet.raw_src_addr.data(), src_sockaddr->sin6_addr.s6_addr, packet.raw_src_addr_length);
	} else {
		// Unsupported source address type
		return SCION_ERR_ADDR_FAMILY_UNKNOWN;
	}

	// Create payload, depending on the protocol.
	std::size_t data_len = 0;
	for (std::size_t i = 0; i < static_cast<std::size_t>(msg.msg_iovlen); i++) {
		data_len += msg.msg_iov[i].iov_len;
	}

	if (data_len > UINT16_MAX) {
		return SCION_ERR_MSG_TOO_LARGE;
	}

	if (static_cast<std::size_t>(msg.msg_iovlen) > SCION_IOV_MAX) {
		return SCION_ERR_MSG_TOO_LARGE;
	}

	// The header of the packet is followed by the path, the header of the UDP or SCMP message and the data. They are
	// sent together as the vectors of one message, so nothing is copied or allocated.
	std::array<std::uint8_t, kMaxHdrLen> packet_hdr;
	std::array<std::uint8_t, kUdpHdrLen> udp_hdr;
	std::array<std::uint8_t, kScmpHdrLen> scmp_hdr;
	std::array<iovec, SCION_IOV_MAX + 3> iov;
	std::size_t iov_len = 1;

	if (packet.path_hdr_len > 0) {
		iov[iov_len].iov_base = const_cast<std::uint8_t *>(packet.path_hdr);
		iov[iov_len].iov_len = packet.path_hdr_len;
		iov_len++;
	}

	if (socket.protocol == SCION_PROTO_UDP) {
		Udp udp_packet;
		udp_packet.data_length = static_cast<std::uint16_t>(data_len);

		// Set Ports
		if (dst_addr->sa_family == AF_INET) {
			// IPv4
			udp_packet.dst_port = ntohs(reinterpret_cast<const sockaddr_in *>(dst_addr)->sin_port);
		} else if (dst_addr->sa_family == AF_INET6) {
			// IPv6
			udp_packet.dst_port = ntohs(reinterpret_cast<const sockaddr_in6 *>(dst_addr)->sin6_port);
		}
		if (socket.src_addr.ss_family == AF_INET) {
			// IPv4
			udp_packet.src_port = ntohs(reinterpret_cast<const sockaddr_in *>(&socket.src_addr)->sin_port);
		} else if (socket.src_addr.ss_family == AF_INET6) {
			// IPv6
			udp_packet.src_port = ntohs(reinterpret_cast<const sockaddr_in6 *>(&socket.src_addr)->sin6_port);
		}

		auto udp_hdr_len = udp_serialize(udp_packet, udp_hdr);
		if (!udp_hdr_len) {
			return udp_hdr_len.error();
		}

		packet.payload_len = static_cast<std::uint16_t>(udp_len(udp_packet));

		Checksum checksum = checksum_init(packet, packet.payload_len, SCION_PROTO_UDP);
		checksum_add(checksum, { udp_hdr.data(), *udp_hdr_len });
		checksum_add_iov(checksum, { msg.msg_iov, static_cast<std::size_t>(msg.msg_iovlen) }, data_len);
		store_be16(udp_hdr.data() + 6, checksum_finish(checksum));

		iov[iov_len].iov_base = udp_hdr.data();
		iov[iov_len].iov_len = *udp_hdr_len;
		iov_len++;

		for (std::size_t i = 0; i < static_cast<std::size_t>(msg.msg_iovlen); i++) {
			iov[iov_len++] = msg.msg_iov[i];
		}
	} else if (socket.protocol == SCION_PROTO_SCMP) {
		if (data_len < kScmpHdrLen) {
			return SCION_ERR_PACKET_FIELD_INVALID;
		}
		packet.payload_len = static_cast<std::uint16_t>(data_len);

		// The checksum is in the message of the caller, which is not changed. Its header is sent from a copy that
		// has the checksum, followed by the rest of the message.
		std::size_t skip = kScmpHdrLen;
		const std::size_t first_iov = iov_len + 1;
		for (std::size_t i = 0; i < static_cast<std::size_t>(msg.msg_iovlen); i++) {
			const iovec &part = msg.msg_iov[i];
			const std::size_t copied = std::min(part.iov_len, skip);
			if (copied > 0) {
				(void)std::memcpy(scmp_hdr.data() + kScmpHdrLen - skip, part.iov_base, copied);
			}
			skip -= copied;
			iov[first_iov + i].iov_base = static_cast<std::uint8_t *>(part.iov_base) + copied;
			iov[first_iov + i].iov_len = part.iov_len - copied;
		}

		store_be16(scmp_hdr.data() + 2, 0);
		Checksum checksum = checksum_init(packet, packet.payload_len, SCION_PROTO_SCMP);
		checksum_add(checksum, scmp_hdr);
		checksum_add_iov(checksum, { &iov[first_iov], static_cast<std::size_t>(msg.msg_iovlen) },
			data_len - kScmpHdrLen);
		store_be16(scmp_hdr.data() + 2, checksum_finish(checksum));

		iov[iov_len].iov_base = scmp_hdr.data();
		iov[iov_len].iov_len = scmp_hdr.size();
		iov_len += 1 + static_cast<std::size_t>(msg.msg_iovlen);
	}

	auto hdr_len = packet_serialize(packet, packet_hdr);
	if (!hdr_len) {
		return hdr_len.error();
	}

	iov[0].iov_base = packet_hdr.data();
	iov[0].iov_len = *hdr_len;
	const std::size_t packet_length = packet_len(packet);

	const sockaddr *next_hop_addr;
	socklen_t next_hop_addr_length;
	if (path->path_type == PathType::Scion) {
		next_hop_addr = reinterpret_cast<const sockaddr *>(&path->underlay_next_hop.addr);
		next_hop_addr_length = path->underlay_next_hop.addrlen;
	} else if (path->path_type == PathType::Empty) {
		next_hop_addr = dst_addr;
		next_hop_addr_length = msg.msg_namelen;
	} else {
		return SCION_ERR_PATH_TYPE_INVALID;
	}

	if (next_hop_addr->sa_family != socket.local_addr_family) {
		return SCION_ERR_ADDR_FAMILY_MISMATCH;
	}

	timespec transmit_time;
	(void)clock_gettime(CLOCK_REALTIME, &transmit_time);

	ssize_t ret;
	do {
		msghdr underlying_msg{};
		underlying_msg.msg_name = const_cast<sockaddr *>(next_hop_addr);
		underlying_msg.msg_namelen = next_hop_addr_length;

		// msg_iovlen is an int on some platforms, iov_len is at most SCION_IOV_MAX + 3
		underlying_msg.msg_iovlen = static_cast<decltype(underlying_msg.msg_iovlen)>(iov_len);
		underlying_msg.msg_iov = iov.data();

		underlying_msg.msg_flags = msg.msg_flags;

		ret = sendmsg(socket.socket_fd, &underlying_msg, flags);
	} while (ret == -1 && errno == EINTR);
	if (ret < 0) {
		if (errno == EAGAIN || errno == EWOULDBLOCK) {
			return SCION_ERR_WOULD_BLOCK;
		}
		if (errno == EACCES) {
			return SCION_ERR_ADDR_INVALID;
		}
		if (errno == EOPNOTSUPP) {
			return SCION_ERR_FLAG_NOT_SUPPORTED;
		}
		if (errno == ENOMEM) {
			return SCION_ERR_MEM_ALLOC_FAIL;
		}
		if (errno == ENOBUFS) {
			return SCION_ERR_OUTPUT_QUEUE_FULL;
		}
		if (errno == EMSGSIZE) {
			return SCION_ERR_MSG_TOO_LARGE;
		}

		(void)fprintf(stderr, "ERROR: encountered an unexpected error when sending packets (%s, code %d)\n",
			errno_str(errno), errno);
		return SCION_ERR_SEND_FAIL;
	}

	if (ret > 0) {
		if (socket.debug) {
			(void)printf("Sending packet over the following path:\n");
			path_print(path);
			(void)printf("\n");
		}

		if (static_cast<std::size_t>(ret) != packet_length) {
			// Packet partially transmitted
			ret = SCION_ERR_SEND_FAIL;
		} else {
			timestamp_record_sent(socket, transmit_time);
			ret = static_cast<ssize_t>(data_len);
		}
	}

	return ret;
}

scion_path *select_path(Socket &socket)
{
	socket.current_path = socket.selector.fn(socket.paths.get(), socket.current_path, socket.selector.ctx);
	return socket.current_path;
}

ssize_t sendmsg_connected_path(Socket &socket, const msghdr &msg, int flags)
{
	scion_path *path = select_path(socket);
	if (path == nullptr) {
		return SCION_ERR_NO_PATHS;
	}

	ssize_t ret = sendmsg_path(socket, msg, flags, path);

	if (ret == SCION_ERR_PATH_EXPIRED) {
		ret = refresh_connected_paths(socket);
		if (ret != 0) {
			return ret;
		}

		path = select_path(socket);
		if (path == nullptr) {
			return SCION_ERR_NO_PATHS;
		}

		ret = sendmsg_path(socket, msg, flags, path);
	}

	return ret;
}

// Gets the paths to a destination that the socket is not connected to. They are fetched if they are not in the cache
// or if they need to be refreshed.
Result<PathCollection *> cached_paths(Socket &socket, scion_ia dst_ia, bool refresh)
{
	if (!refresh) {
		PathCollection *paths = socket.path_cache.get(dst_ia);
		if (paths != nullptr) {
			return paths;
		}
	}

	auto fetched = fetch_paths(socket, dst_ia);
	if (!fetched) {
		return fail(fetched.error());
	}

	if ((*fetched)->paths.empty()) {
		return fail(SCION_ERR_NO_PATHS);
	}

	return socket.path_cache.put(dst_ia, std::move(*fetched));
}

ssize_t sendmsg_cached_path(Socket &socket, const msghdr &msg, int flags, scion_ia dst_ia)
{
	auto paths = cached_paths(socket, dst_ia, /* refresh: */ false);
	if (!paths) {
		return paths.error();
	}

	ssize_t ret = sendmsg_path(socket, msg, flags, (*paths)->paths.front().get());

	if (ret == SCION_ERR_PATH_EXPIRED) {
		paths = cached_paths(socket, dst_ia, /* refresh: */ true);
		if (!paths) {
			return paths.error();
		}

		ret = sendmsg_path(socket, msg, flags, (*paths)->paths.front().get());
	}

	return ret;
}

#ifdef MSG_ERRQUEUE
// Receives a message from the error queue of the underlying socket. That is where the kernel puts the transmit
// timestamps. The message is not a SCION packet, so it is returned as it is.
ssize_t recv_error_queue(Socket &socket, msghdr *msg, int flags)
{
	ssize_t ret;
	do {
		ret = recvmsg(socket.socket_fd, msg, flags);
	} while (ret == -1 && errno == EINTR);

	if (ret < 0) {
		if (errno == EAGAIN || errno == EWOULDBLOCK) {
			return SCION_ERR_WOULD_BLOCK;
		}

		(void)fprintf(stderr, "ERROR: encountered an unexpected error when receiving packets (%s, code %d)\n",
			errno_str(errno), errno);
		return SCION_ERR_RECV_FAIL;
	}

	return ret;
}
#endif

// Whether the library implements a control message of the underlying socket.
bool is_implemented_control_message(const cmsghdr *cmsg)
{
#ifdef SCM_TIMESTAMPING
	return cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SCM_TIMESTAMPING;
#else
	(void)cmsg;
	return false;
#endif
}

// Removes the control messages that the library does not implement, and moves the others to the start of the buffer.
void remove_unimplemented_control_messages(msghdr *msg)
{
	auto *control = static_cast<char *>(msg->msg_control);
	std::size_t kept = 0;

	cmsghdr *cmsg = CMSG_FIRSTHDR(msg);
	while (cmsg != nullptr) {
		// A message that is moved is overwritten, so the next one is looked up first.
		cmsghdr *next = CMSG_NXTHDR(msg, cmsg);

		if (is_implemented_control_message(cmsg) && cmsg->cmsg_len >= CMSG_LEN(0)) {
			const std::size_t offset = static_cast<std::size_t>(reinterpret_cast<char *>(cmsg) - control);
			std::size_t space = CMSG_SPACE(cmsg->cmsg_len - CMSG_LEN(0));
			if (space > msg->msg_controllen - offset) {
				space = msg->msg_controllen - offset;
			}

			(void)std::memmove(control + kept, cmsg, space);
			kept += space;
		}

		cmsg = next;
	}

	msg->msg_controllen = static_cast<decltype(msg->msg_controllen)>(kept);
}

// The maximum length of a SCION packet with an SCMP message, so an SCMP error is received whole in a buffer of it.
// https://github.com/scionproto/scion/blob/1774186e80e43118a2f9a3f7e989d4af3479a937/pkg/slayers/scmp.go#L39
constexpr std::size_t kRecvHeadLen = 1232;

static_assert(kRecvHeadLen >= kMaxHdrLen + kUdpHdrLen, "the headers must fit in the head buffer");

// Finds the buffer of a message that contains the byte at the offset, and makes the offset relative to that buffer.
std::size_t find_iov(const iovec *iov, std::size_t &offset)
{
	std::size_t i = 0;
	while (offset >= iov[i].iov_len) {
		offset -= iov[i].iov_len;
		i++;
	}

	return i;
}

// Moves bytes in the buffers of a message to a later offset. They are moved from the end, so they are not overwritten
// before they are moved.
void iov_move_forward(const iovec *iov, std::size_t dst, std::size_t src, std::size_t len)
{
	while (len > 0) {
		std::size_t src_offset = src + len - 1;
		const std::size_t src_i = find_iov(iov, src_offset);
		std::size_t dst_offset = dst + len - 1;
		const std::size_t dst_i = find_iov(iov, dst_offset);

		// The last bytes that are in one buffer both where they are and where they go
		const std::size_t chunk = std::min({ src_offset + 1, dst_offset + 1, len });

		(void)std::memmove(static_cast<std::uint8_t *>(iov[dst_i].iov_base) + dst_offset + 1 - chunk,
			static_cast<const std::uint8_t *>(iov[src_i].iov_base) + src_offset + 1 - chunk, chunk);
		len -= chunk;
	}
}

// Copies bytes to the start of the buffers of a message.
void copy_to_iov(const iovec *iov, const std::uint8_t *src, std::size_t len)
{
	for (std::size_t i = 0; len > 0; i++) {
		const std::size_t chunk = std::min(iov[i].iov_len, len);
		(void)std::memcpy(iov[i].iov_base, src, chunk);
		src += chunk;
		len -= chunk;
	}
}

// Puts the data of a received packet at the start of the buffers of a message, as much as fits. The kernel received
// the first part of the data in the head buffer and the rest at the start of the buffers. Returns the length that fits.
std::size_t move_data_to_iov(const iovec *iov, std::size_t buf_len, const std::uint8_t *head_data,
	std::size_t head_data_len, std::size_t rest_len)
{
	const std::size_t first_len = std::min(head_data_len, buf_len);
	const std::size_t moved_len = std::min(rest_len, buf_len - first_len);

	if (first_len > 0) {
		iov_move_forward(iov, first_len, 0, moved_len);
		copy_to_iov(iov, head_data, first_len);
	}

	return first_len + moved_len;
}

// Consumes the packet at the head of the queue of the underlying socket, after a peek at a packet that is ignored.
Error discard_peeked_packet(const Socket &socket)
{
	std::uint8_t discarded;
	ssize_t ret;
	do {
		ret = recv(socket.socket_fd, &discarded, sizeof(discarded), MSG_DONTWAIT);
	} while (ret == -1 && errno == EINTR);
	if (ret < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
		return SCION_ERR_RECV_FAIL;
	}
	return kOk;
}

} // namespace

void SocketDeleter::operator()(Socket *socket) const noexcept
{
	// The errors can be ignored, the file descriptor is closed for sure
	if (socket->socket_fd != -1) {
		(void)close(socket->socket_fd);
	}
	delete socket;
}

Result<SocketPtr> socket_open(scion_addr_family addr_family, int type, scion_proto protocol, const Network *network)
{
	SocketPtr sock(new (std::nothrow) Socket);
	if (sock == nullptr) {
		return fail(SCION_ERR_MEM_ALLOC_FAIL);
	}

	sock->network = network;

	if (network && network->topology->local_addr_family != addr_family) {
		return fail(SCION_ERR_NETWORK_ADDR_FAMILY_MISMATCH);
	}

	if (addr_family != SCION_AF_INET && addr_family != SCION_AF_INET6) {
		return fail(SCION_ERR_ADDR_FAMILY_UNKNOWN);
	}
	sock->local_addr_family = addr_family;

	// Get rid of the flags
	const int socket_type = type & kSockTypeMask;

	if (socket_type == SCION_SOCK_DGRAM) {
		// DGRAM sockets must have protocol UDP
		if (protocol != SCION_PROTO_UDP) {
			return fail(SCION_ERR_PROTO_INCOMPATIBLE);
		}
	} else if (socket_type == SCION_SOCK_RAW) {
		// Any protocol is allowed
	} else {
		return fail(SCION_ERR_SOCK_TYPE_UNKNOWN);
	}

	sock->type = type;
	// Add original flags to datagram socket
	const int underlying_socket_type = SOCK_DGRAM | (type & ~kSockTypeMask);

	if (protocol != SCION_PROTO_UDP && protocol != SCION_PROTO_SCMP) {
		return fail(SCION_ERR_PROTO_UNKNOWN);
	}
	sock->protocol = protocol;

	sock->socket_fd = socket(static_cast<int>(addr_family), underlying_socket_type, 0);

	if (sock->socket_fd == -1) {
		(void)fprintf(stderr, "ERROR: encountered an unexpected error when creating the socket (%s, code %d)\n",
			errno_str(errno), errno);
		return fail(SCION_ERR_GENERIC);
	}

	sock->paths = nullptr;
	sock->policy = scion_policy_least_hops;
	sock->selector = default_selector();
	sock->current_path = nullptr;

	sock->src_addr_len = sizeof(sock->src_addr);

	if (network != nullptr) {
		// get arbitrary border router
		auto probe_underlay = topology_next_underlay_hop(*network->topology, kInterfaceAny);
		if (!probe_underlay) {
			return fail(probe_underlay.error());
		}

		sockaddr_storage src_addr;
		socklen_t src_addr_len = sizeof(src_addr);
		// determine the source address by connecting to the border router
		const int ret = underlay_probe(*probe_underlay, reinterpret_cast<sockaddr *>(&src_addr), &src_addr_len);
		if (ret != 0) {
			return fail(ret);
		}

		set_source_address(*sock, reinterpret_cast<sockaddr *>(&src_addr), src_addr_len, /* with_port */ false);
	}

	return sock;
}

Error socket_connect(Socket &sock, const sockaddr *addr, socklen_t addrlen, scion_ia ia)
{
	assert(addr);
	int ret;

	if (sock.network == nullptr) {
		return SCION_ERR_NETWORK_UNKNOWN;
	}

	ret = bind_if_unbound(sock);
	if (ret != 0) {
		return ret;
	}

	const sockaddr_storage old_dst_addr = sock.dst_addr;
	const socklen_t old_dst_addr_len = sock.dst_addr_len;
	const scion_ia old_dst_ia = sock.dst_ia;

	(void)memcpy(&sock.dst_addr, addr, addrlen);
	sock.dst_addr_len = addrlen;
	sock.dst_ia = ia;

	ret = refresh_connected_paths(sock);
	if (ret != 0) {
		// The paths still belong to the old destination
		sock.dst_addr = old_dst_addr;
		sock.dst_addr_len = old_dst_addr_len;
		sock.dst_ia = old_dst_ia;
		return ret;
	}

	sock.is_connected = true;

	return 0;
}

ssize_t socket_sendmsg(Socket &sock, const msghdr &msg, int flags, scion_ia dst_ia, Path *path)
{
	msghdr underlying_msg = msg;

	ssize_t ret;

	if (msg.msg_control != nullptr && msg.msg_controllen > 0) {
		return SCION_ERR_CONTROL_MSG_NOT_IMPLEMENTED;
	}

	if (path == nullptr && sock.network == nullptr) {
		return SCION_ERR_NETWORK_UNKNOWN;
	}

	if ((flags & kImplementedSendFlags) != flags) {
		return SCION_ERR_FLAG_NOT_IMPLEMENTED;
	}

	ret = bind_if_unbound(sock);
	if (ret != 0) {
		return ret;
	}

	if (msg.msg_name == nullptr) {
		if (!sock.is_connected) {
			return SCION_ERR_NOT_CONNECTED;
		}

		underlying_msg.msg_name = &sock.dst_addr;
		underlying_msg.msg_namelen = sock.dst_addr_len;
		dst_ia = sock.dst_ia;
	}

	if (path != nullptr && path->dst != dst_ia) {
		return SCION_ERR_DST_MISMATCH;
	}

	// Handle path, there are 3 different cases:
	// 1. No path was provided but destination IA matches the connected IA
	//    --> Use connected path
	// 2. No path was provided and destination IA does not match the connected IA
	//    --> Use the cached paths to the destination, which are fetched the first time
	// 3. A path was provided as an argument
	//    --> Use the provided path
	if (path == nullptr) {
		if (sock.is_connected && sock.dst_ia == dst_ia) {
			return sendmsg_connected_path(sock, underlying_msg, flags);
		}

		return sendmsg_cached_path(sock, underlying_msg, flags, dst_ia);
	}

	return sendmsg_path(sock, underlying_msg, flags, path);
}

ssize_t socket_recvmsg(Socket &sock, msghdr &msg_ref, int flags, scion_ia *src_ia, Path *path)
{
	msghdr *msg = &msg_ref;

	if ((flags & kImplementedRecvFlags) != flags) {
		return SCION_ERR_FLAG_NOT_IMPLEMENTED;
	}

#ifdef MSG_ERRQUEUE
	if ((flags & MSG_ERRQUEUE) != 0) {
		return recv_error_queue(sock, msg, flags);
	}
#endif

	if (static_cast<std::size_t>(msg->msg_iovlen) > SCION_IOV_MAX) {
		return SCION_ERR_MSG_TOO_LARGE;
	}

	std::size_t buf_len = 0;
	for (std::size_t i = 0; i < static_cast<std::size_t>(msg->msg_iovlen); i++) {
		buf_len += msg->msg_iov[i].iov_len;
	}

	// A packet that is ignored is consumed when it was only peeked at, and the next one is received
	const auto ignore = [&]() -> int {
		if ((flags & MSG_PEEK) != 0) {
			return discard_peeked_packet(sock);
		}
		return 0;
	};

	while (true) {
		// Not initialized: recvmsg writes the address of the sender (zeroing 128 bytes with rep stos would cost more
		// than the rest of the function)
		sockaddr_storage underlay_addr;

		msghdr raw_msg{};
		raw_msg.msg_name = &underlay_addr;
		raw_msg.msg_namelen = sizeof(underlay_addr);

		// The headers are received in the head buffer and the packet continues in the buffers of the caller, so the
		// data is copied once, to the start of the buffers. An SCMP error is needed whole, even if the buffers are
		// smaller, and it fits in the head buffer.
		std::array<std::uint8_t, kRecvHeadLen> head;
		std::array<iovec, SCION_IOV_MAX + 1> iov;
		iov[0].iov_base = head.data();
		iov[0].iov_len = head.size();
		for (std::size_t i = 0; i < static_cast<std::size_t>(msg->msg_iovlen); i++) {
			iov[i + 1] = msg->msg_iov[i];
		}

		raw_msg.msg_iov = iov.data();
		raw_msg.msg_iovlen = msg->msg_iovlen + 1;

		raw_msg.msg_control = msg->msg_control;
		raw_msg.msg_controllen = msg->msg_controllen;

		ssize_t ret;
		do {
			ret = recvmsg(sock.socket_fd, &raw_msg, flags);
		} while (ret == -1 && errno == EINTR);

		if (ret < 0) {
			if (errno == EAGAIN || errno == EWOULDBLOCK) {
				return SCION_ERR_WOULD_BLOCK;
			}

			(void)fprintf(stderr, "ERROR: encountered an unexpected error when receiving packets (%s, code %d)\n",
				errno_str(errno), errno);
			return SCION_ERR_RECV_FAIL;
		}

		const auto received_len = static_cast<std::size_t>(ret);
		const std::size_t head_len = std::min(received_len, head.size());

		auto received = packet_deserialize({ head.data(), head_len });
		if (!received) {
			// Ignore packet
			if (const int err = ignore(); err != 0) {
				return err;
			}
			continue;
		}
		const Packet &packet = *received;

		// A packet that is shorter than its header announces is malformed, unless it did not fit in the buffers
		const std::size_t hdr_len = packet_hdr_len(packet);
		const bool truncated = (raw_msg.msg_flags & MSG_TRUNC) != 0;
		if (!truncated && received_len < hdr_len + packet.payload_len) {
			// Ignore packet
			if (const int err = ignore(); err != 0) {
				return err;
			}
			continue;
		}

		// Packet is for another AS
		if (sock.network != nullptr && packet.dst_ia != sock.network->topology->ia) {
			// Ignore packet
			if (const int err = ignore(); err != 0) {
				return err;
			}
			continue;
		}

		// The part of the payload that was received, and the part of it that is in the head buffer
		const std::size_t payload_len = std::min(received_len - hdr_len, static_cast<std::size_t>(packet.payload_len));
		const std::size_t head_payload_len = std::min(head_len - hdr_len, payload_len);
		const std::span<const std::uint8_t> head_payload(packet.payload, head_payload_len);

		std::uint16_t src_port;
		// Where the data starts in the payload, and its length as the headers announce it
		std::size_t data_offset;
		std::size_t data_len;

		// Deserialize packet
		if (packet.next_hdr == 17) {
			auto udp = udp_deserialize(head_payload);
			if (!udp || udp_len(*udp) > packet.payload_len) {
				// Ignore packet
				if (const int err = ignore(); err != 0) {
					return err;
				}
				continue;
			}

			src_port = udp->src_port;
			data_offset = kUdpHdrLen;
			data_len = udp->data_length;
		} else if (packet.next_hdr == 202) {
			// SCMP message
			src_port = 0; // No port on SCMP
			data_offset = 0;
			data_len = packet.payload_len;
		} else {
			// Ignore packet
			if (const int err = ignore(); err != 0) {
				return err;
			}
			continue;
		}

		// The checksum covers the whole message, so it is only verified if the message fit in the buffers. The message
		// starts in the head buffer and continues at the start of the buffers of the caller.
		if (!truncated) {
			Checksum checksum = checksum_init(packet, packet.payload_len, packet.next_hdr);
			checksum_add(checksum, head_payload);
			checksum_add_iov(checksum, { msg->msg_iov, static_cast<std::size_t>(msg->msg_iovlen) },
				payload_len - head_payload_len);
			if (checksum_finish(checksum) != 0) {
				// Ignore packet
				if (const int err = ignore(); err != 0) {
					return err;
				}
				continue;
			}
		}

		// Determine sender address. Only the sockaddr_in or sockaddr_in6 in it is initialized, and only sender_addr_len
		// bytes of it are used (zeroing the whole sockaddr_storage costs more than the rest of building it).
		sockaddr_storage sender_addr;
		socklen_t sender_addr_len;
		if (packet.raw_src_addr_length == 4) {
			sender_addr_len = sizeof(sockaddr_in);

			auto *sender_addr_in = reinterpret_cast<sockaddr_in *>(&sender_addr);
			*sender_addr_in = sockaddr_in{};
			sender_addr_in->sin_family = AF_INET;
			(void)memcpy(&sender_addr_in->sin_addr.s_addr, packet.raw_src_addr.data(), packet.raw_src_addr_length);
			sender_addr_in->sin_port = htons(src_port);
		} else if (packet.raw_src_addr_length == 16) {
			sender_addr_len = sizeof(sockaddr_in6);

			auto *src_addr_in6 = reinterpret_cast<sockaddr_in6 *>(&sender_addr);
			*src_addr_in6 = sockaddr_in6{};
			src_addr_in6->sin6_family = AF_INET6;
			(void)memcpy(&src_addr_in6->sin6_addr.s6_addr, packet.raw_src_addr.data(), packet.raw_src_addr_length);
			src_addr_in6->sin6_port = htons(src_port);
		} else {
			// Ignore packet
			if (const int err = ignore(); err != 0) {
				return err;
			}
			continue;
		}

		// SCMP error received. It is in the head buffer, which is as long as an SCMP error can be.
		if (packet.next_hdr == SCION_PROTO_SCMP && scmp_is_error(head_payload)) {
			// Mark the affected paths as down and trigger the SCMP error handler
			if (sock.paths != nullptr || sock.scmp_error_handler.fn != nullptr) {
				// The quoted packet stays in the buffer of this function, the handler only reads it
				scion_scmp_error scmp_error{};
				const int err = scmp_error_deserialize(head_payload, scmp_error);
				if (err == 0) {
					if (sock.paths != nullptr) {
						path_collection_mark_down(*sock.paths, scmp_error);
					}
					if (sock.scmp_error_handler.fn != nullptr) {
						sock.scmp_error_handler.fn(&scmp_error, sock.scmp_error_handler.ctx);
					}
				} else if (sock.debug) {
					(void)fprintf(stderr, "Ignoring an SCMP error message that cannot be parsed (%s, code %d)\n",
						strerror(err), err);
				}
			}

			// Ignore packet
			if (const int err = ignore(); err != 0) {
				return err;
			}
			continue;
		}

		// Packet has unexpected protocol
		if (packet.next_hdr != sock.protocol) {
			// Ignore packet
			if (const int err = ignore(); err != 0) {
				return err;
			}
			continue;
		}

		// Socket is connected, but packet does not come from connected destination
		if (sock.is_connected
			&& (packet.src_ia != sock.dst_ia
				|| !sockaddr_eq(sock.protocol, reinterpret_cast<const sockaddr *>(&sock.dst_addr),
					reinterpret_cast<const sockaddr *>(&sender_addr)))) {
			// Ignore packet
			if (const int err = ignore(); err != 0) {
				return err;
			}
			continue;
		}

		// All criteria are met, so we can return the packet

		// Set source address of socket to destination address of packet if not known yet
		if (!is_source_address_set(sock)) {
			if (packet.dst_addr_type == kAddrTypeT4Ip) {
				sockaddr_in sockaddr_in_addr{};
				sockaddr_in_addr.sin_family = AF_INET;
				(void)memcpy(
					&sockaddr_in_addr.sin_addr.s_addr, packet.raw_dst_addr.data(), packet.raw_dst_addr_length);

				set_source_address(sock, reinterpret_cast<sockaddr *>(&sockaddr_in_addr),
					sizeof(sockaddr_in_addr), /* with_port*/ false);
			} else if (packet.dst_addr_type == kAddrTypeT16Ip) {
				sockaddr_in6 sockaddr_in6_addr{};
				sockaddr_in6_addr.sin6_family = AF_INET6;
				(void)memcpy(
					&sockaddr_in6_addr.sin6_addr.s6_addr, packet.raw_dst_addr.data(), packet.raw_dst_addr_length);

				set_source_address(sock, reinterpret_cast<sockaddr *>(&sockaddr_in6_addr),
					sizeof(sockaddr_in6_addr), /* with_port*/ false);
			}
		}

		// The data that was received, and the part of it that is in the head buffer
		const std::size_t received_data_len = std::min(payload_len - data_offset, data_len);
		const std::size_t head_data_len = std::min(head_payload_len - data_offset, received_data_len);
		const std::size_t recv_len = move_data_to_iov(
			msg->msg_iov, buf_len, packet.payload + data_offset, head_data_len, received_data_len - head_data_len);

		msg->msg_flags = raw_msg.msg_flags & ~MSG_TRUNC;
		if (recv_len < data_len) {
			msg->msg_flags |= MSG_TRUNC;
		}
		msg->msg_controllen = raw_msg.msg_controllen;
		remove_unimplemented_control_messages(msg);

		if (msg->msg_name != nullptr) {
			if (msg->msg_namelen < sender_addr_len) {
				return SCION_ERR_ADDR_BUF_TOO_SMALL;
			}

			msg->msg_namelen = sender_addr_len;
			(void)memcpy(msg->msg_name, &sender_addr, sender_addr_len);
		}

		if (src_ia != nullptr) {
			*src_ia = packet.src_ia;
		}

		if (path != nullptr) {
			const int err = path_set_raw(*path, packet.src_ia, packet.dst_ia,
				static_cast<PathType>(packet.path_type), { packet.path_hdr, packet.path_hdr_len });
			if (err != 0) {
				return err;
			}

			path->underlay_next_hop.addr_family = sock.local_addr_family;
			path->underlay_next_hop.addrlen = raw_msg.msg_namelen;
			(void)memcpy(&path->underlay_next_hop.addr, raw_msg.msg_name, raw_msg.msg_namelen);
		}

		return static_cast<ssize_t>(recv_len);
	}
}

Error socket_getsockopt(const Socket &sock, int level, int optname, void *optval, socklen_t *optlen)
{
	assert(optval);
	assert(optlen);
	int ret = 0;

	if (level == SOL_SOCKET && optname == SCION_SO_DEBUG) {
		if (*optlen < sizeof(bool)) {
			return SCION_ERR_BUF_TOO_SMALL;
		}

		*static_cast<bool *>(optval) = sock.debug;
	} else {
		ret = getsockopt(sock.socket_fd, level, optname, optval, optlen);
		if (ret == -1) {
			if (errno == EFAULT) {
				ret = SCION_ERR_BUF_TOO_SMALL;
			} else if (errno == EINVAL || errno == ENOPROTOOPT) {
				ret = SCION_ERR_SOCK_OPT_INVALID;
			} else {
				(void)fprintf(stderr,
					"ERROR: encountered an unexpected error when getting socket option (%s, code %d)\n",
					errno_str(errno), errno);
				ret = SCION_ERR_GENERIC;
			}
		}
	}

	return ret;
}

Error socket_setsockopt(Socket &sock, int level, int optname, const void *optval, socklen_t optlen)
{
	assert(optval);
	int ret = 0;

	if (level == SOL_SOCKET && optname == SCION_SO_DEBUG) {
		sock.debug = *static_cast<const bool *>(optval);
	} else {
		ret = setsockopt(sock.socket_fd, level, optname, optval, optlen);
		if (ret == -1) {
			if (errno == EFAULT) {
				ret = SCION_ERR_BUF_TOO_SMALL;
			} else if (errno == EINVAL || errno == ENOPROTOOPT) {
				ret = SCION_ERR_SOCK_OPT_INVALID;
			} else {
				(void)fprintf(stderr,
					"ERROR: encountered an unexpected error when setting socket option (%s, code %d)\n",
					errno_str(errno), errno);
				ret = SCION_ERR_GENERIC;
			}
		}
#ifdef SO_TIMESTAMPING
		else if (level == SOL_SOCKET && optname == SO_TIMESTAMPING && optlen >= sizeof(int)) {
			int flags;
			(void)memcpy(&flags, optval, sizeof(flags));
			timestamp_flags_changed(sock, flags);
		}
#endif
	}

	return ret;
}

Error socket_bind(Socket &sock, const sockaddr *addr, socklen_t addrlen)
{
	assert(addr);
	int ret;

	if (sock.is_bound) {
		return SCION_ERR_ALREADY_BOUND;
	}

	if (!(addr->sa_family == SCION_AF_INET || addr->sa_family == SCION_AF_INET6)) {
		return SCION_ERR_ADDR_FAMILY_UNKNOWN;
	}

	if (addr->sa_family != sock.local_addr_family) {
		return SCION_ERR_ADDR_FAMILY_MISMATCH;
	}

	ret = bind(sock.socket_fd, addr, addrlen);
	if (ret != 0) {
		if (errno == EADDRINUSE) {
			return SCION_ERR_ADDR_IN_USE;
		}

		if (errno == EADDRNOTAVAIL) {
			return SCION_ERR_ADDR_NOT_AVAILABLE;
		}

		(void)fprintf(stderr, "ERROR: encountered an unexpected error when binding (code: %d)\n", errno);
		return SCION_ERR_GENERIC;
	}

	sockaddr_storage src_addr;
	socklen_t src_addr_len = sizeof(src_addr);

	ret = getsockname(sock.socket_fd, reinterpret_cast<sockaddr *>(&src_addr), &src_addr_len);
	if (ret != 0) {
		(void)fprintf(stderr, "ERROR: encountered an unexpected error after binding (code: %d)\n", errno);
		return SCION_ERR_GENERIC;
	}

	set_source_address(sock, reinterpret_cast<sockaddr *>(&src_addr), src_addr_len, /* with_port */ true);

	sock.is_bound = true;

	return 0;
}

Error socket_getsockname(const Socket &sock, sockaddr *addr, socklen_t *addrlen, scion_ia *ia)
{
	if (!sock.is_bound) {
		return SCION_ERR_NOT_BOUND;
	}

	if (addr != nullptr) {
		assert(addrlen);

		sockaddr_storage src_addr;
		socklen_t src_addr_len = sizeof(src_addr);

		const int ret = get_source_address(sock, reinterpret_cast<sockaddr *>(&src_addr), &src_addr_len);
		if (ret != 0) {
			return ret;
		}

		if (*addrlen < src_addr_len) {
			return SCION_ERR_ADDR_BUF_TOO_SMALL;
		}

		(void)memcpy(addr, &src_addr, src_addr_len);
		*addrlen = src_addr_len;
	}

	if (ia != nullptr) {
		if (sock.network == nullptr) {
			return SCION_ERR_NETWORK_UNKNOWN;
		}

		*ia = sock.network->topology->ia;
	}

	return 0;
}

Error socket_set_policy(Socket &sock, const scion_policy &policy)
{
	int ret = 0;

	sock.policy = policy;

	// The cached paths were chosen by the old policy
	sock.path_cache.clear();

	if (sock.is_connected) {
		ret = refresh_connected_paths(sock);
	}

	return ret;
}

} // namespace scion

// ---------------------------------------------------------------------------------------------------------------
// C API

extern "C" {

int scion_socket(struct scion_socket **scion_sock, enum scion_addr_family addr_family, int type,
	enum scion_proto protocol, const struct scion_network *network)
{
	assert(scion_sock);

	auto sock = scion::socket_open(addr_family, type, protocol, network);
	if (!sock) {
		return sock.error();
	}

	*scion_sock = sock->release();

	return 0;
}

int scion_connect(struct scion_socket *scion_sock, const struct sockaddr *addr, socklen_t addrlen, scion_ia ia)
{
	assert(scion_sock);

	return scion::socket_connect(*scion_sock, addr, addrlen, ia);
}

ssize_t scion_send(struct scion_socket *scion_sock, const void *buf, size_t size, int flags)
{
	if (scion_sock->network == nullptr) {
		return SCION_ERR_NETWORK_UNKNOWN;
	}

	return scion_sendto(scion_sock, buf, size, flags, nullptr, 0, 0, nullptr);
}

ssize_t scion_sendto(struct scion_socket *scion_sock, const void *buf, size_t size, int flags,
	const struct sockaddr *dst_addr, socklen_t addrlen, scion_ia dst_ia, struct scion_path *path)
{
	assert(scion_sock);
	assert(size == 0 || buf);

	iovec iov{};
	iov.iov_base = const_cast<void *>(buf);
	iov.iov_len = size;

	msghdr msg{};
	msg.msg_name = const_cast<sockaddr *>(dst_addr);
	msg.msg_namelen = addrlen;
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	msg.msg_control = nullptr;
	msg.msg_controllen = 0;
	msg.msg_flags = 0;

	return scion::socket_sendmsg(*scion_sock, msg, flags, dst_ia, path);
}

ssize_t scion_sendmsg(
	struct scion_socket *scion_sock, const struct msghdr *msg, int flags, scion_ia dst_ia, struct scion_path *path)
{
	assert(scion_sock);
	assert(msg);

	return scion::socket_sendmsg(*scion_sock, *msg, flags, dst_ia, path);
}

ssize_t scion_recv(struct scion_socket *scion_sock, void *buf, size_t size, int flags)
{
	return scion_recvfrom(scion_sock, buf, size, flags, nullptr, nullptr, nullptr, nullptr);
}

ssize_t scion_recvfrom(struct scion_socket *scion_sock, void *buf, size_t size, int flags, struct sockaddr *src_addr,
	socklen_t *addrlen, scion_ia *src_ia, struct scion_path *path)
{
	assert(scion_sock);
	assert(buf);

	msghdr msg{};
	msg.msg_name = src_addr;

	if (src_addr != nullptr) {
		assert(addrlen);
		msg.msg_namelen = *addrlen;
	}

	iovec iov{};
	iov.iov_base = buf;
	iov.iov_len = size;

	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;

	msg.msg_control = nullptr;
	msg.msg_controllen = 0;

	msg.msg_flags = 0;

	const ssize_t ret = scion::socket_recvmsg(*scion_sock, msg, flags, src_ia, path);

	if (ret > 0) {
		if (addrlen) {
			*addrlen = msg.msg_namelen;
		}
	}

	return ret;
}

ssize_t scion_recvmsg(
	struct scion_socket *scion_sock, struct msghdr *msg, int flags, scion_ia *src_ia, struct scion_path *path)
{
	assert(scion_sock);
	assert(msg);

	return scion::socket_recvmsg(*scion_sock, *msg, flags, src_ia, path);
}

int scion_getsockopt(const struct scion_socket *scion_sock, int level, int optname, void *optval, socklen_t *optlen)
{
	assert(scion_sock);

	return scion::socket_getsockopt(*scion_sock, level, optname, optval, optlen);
}

int scion_setsockopt(struct scion_socket *scion_sock, int level, int optname, const void *optval, socklen_t optlen)
{
	assert(scion_sock);

	return scion::socket_setsockopt(*scion_sock, level, optname, optval, optlen);
}

int scion_bind(struct scion_socket *scion_sock, const struct sockaddr *addr, socklen_t addrlen)
{
	assert(scion_sock);

	return scion::socket_bind(*scion_sock, addr, addrlen);
}

int scion_close(struct scion_socket *scion_sock)
{
	assert(scion_sock);

	scion::SocketDeleter{}(scion_sock);

	return 0;
}

int scion_getsockname(const struct scion_socket *scion_sock, struct sockaddr *addr, socklen_t *addrlen, scion_ia *ia)
{
	assert(scion_sock);

	return scion::socket_getsockname(*scion_sock, addr, addrlen, ia);
}

int scion_getsockfd(const struct scion_socket *scion_sock, int *fd)
{
	assert(scion_sock);
	assert(fd);

	*fd = scion_sock->socket_fd;

	return 0;
}

int scion_setsockerrhandler(struct scion_socket *scion_sock, const struct scion_scmp_error_handler *handler)
{
	assert(scion_sock);
	assert(handler);

	scion_sock->scmp_error_handler = *handler;

	return 0;
}

int scion_setsockpolicy(struct scion_socket *scion_sock, const struct scion_policy *policy)
{
	assert(scion_sock);
	assert(policy);

	return scion::socket_set_policy(*scion_sock, *policy);
}

int scion_setsockselector(struct scion_socket *scion_sock, const struct scion_selector *selector)
{
	assert(scion_sock);
	assert(selector);
	assert(selector->fn);

	scion_sock->selector = *selector;

	return 0;
}
} // extern "C"
