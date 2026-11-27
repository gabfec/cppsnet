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

#include <memory>
#include <sys/socket.h>
#include <sys/types.h>

#include "common/isd_as.hpp"
#include "common/path_collection.hpp"
#include "control_plane/network.hpp"
#include "data_plane/path.hpp"
#include "data_plane/path_cache.hpp"
#include "data_plane/timestamp_state.hpp"
#include "error.hpp"
#include "scion/scion.h"
#include "scion/scion_policy.h"
#include "scion/scion_scmp.h"
#include "scion/scion_selector.h"

/**
 * A SCION socket, the type behind the opaque struct scion_socket of the C API (struct scion_socket of csnet), defined
 * at global scope under its C name; alias scion::Socket. Created with new (std::nothrow) by scion_socket() and
 * deleted by scion_close(). The members are the ones of csnet.
 */
struct scion_socket {
	/** The file descriptor of the underlying UDP socket. */
	int socket_fd = -1;
	scion_addr_family local_addr_family = SCION_AF_INET;
	/** The socket type: SCION_SOCK_DGRAM or SCION_SOCK_RAW, possibly ORed with OS flags. */
	int type = 0;
	scion_proto protocol = SCION_PROTO_UDP;
	/** The network the socket belongs to, not owned. nullptr for a socket without network (only for tests). */
	const struct scion_network *network = nullptr;
	sockaddr_storage src_addr{};
	socklen_t src_addr_len = 0;
	bool is_src_addr_set = false;
	/** The destination of a connected socket. */
	sockaddr_storage dst_addr{};
	socklen_t dst_addr_len = 0;
	scion_ia dst_ia = 0;
	/** The paths to dst_ia of a connected socket, after the policy was applied. */
	std::unique_ptr<scion_path_collection> paths;
	scion_policy policy{};
	scion_selector selector{};
	/** The paths to the destinations that the socket sends to without being connected to them. */
	scion::PathCache path_cache;
	/** The path in use, points into paths; nullptr if none was selected yet. Not owned. */
	scion_path *current_path = nullptr;
	scion_scmp_error_handler scmp_error_handler{};
	bool is_bound = false;
	bool is_connected = false;
	bool debug = false;
	scion::TimestampState timestamps;
};

namespace scion {

// The elaborated type specifier is needed: the C API also has a function named scion_socket().
using Socket = struct ::scion_socket;

// The socket functions behind the C API (scion_socket(), scion_bind(), ...) and the C++ API (scion/scion.hpp). The
// errors are the SCION_ERR_* values, the functions that return ssize_t return the number of bytes or a negative error.

/** Closes the underlying socket and deletes a socket (scion_close()). */
struct SocketDeleter {
	void operator()(Socket *socket) const noexcept;
};

/** A socket that is closed when the pointer is destroyed. */
using SocketPtr = std::unique_ptr<Socket, SocketDeleter>;

/**
 * Opens a socket (scion_socket()). With a network, the source address is determined by connecting to a border router of
 * the topology. A socket without network (nullptr) has to be bound and needs explicit paths.
 */
[[nodiscard]] Result<SocketPtr> socket_open(
	scion_addr_family addr_family, int type, scion_proto protocol, const Network *network);

/** Binds a socket to an address (scion_bind()). */
[[nodiscard]] Error socket_bind(Socket &socket, const sockaddr *addr, socklen_t addrlen);

/** Connects a socket to a destination and fetches the paths to it (scion_connect()). */
[[nodiscard]] Error socket_connect(Socket &socket, const sockaddr *addr, socklen_t addrlen, scion_ia ia);

/**
 * Sends a message (scion_sendmsg()). If msg.msg_name is nullptr the message goes to the connected destination, if path
 * is nullptr the path is chosen by the selector (connected destination) or taken from the path cache.
 */
[[nodiscard]] ssize_t socket_sendmsg(Socket &socket, const msghdr &msg, int flags, scion_ia dst_ia, Path *path);

/** Receives a message (scion_recvmsg()). src_ia and path may be nullptr. */
[[nodiscard]] ssize_t socket_recvmsg(Socket &socket, msghdr &msg, int flags, scion_ia *src_ia, Path *path);

/** Gets a socket option, SCION_SO_DEBUG or one of the underlying socket (scion_getsockopt()). */
[[nodiscard]] Error socket_getsockopt(
	const Socket &socket, int level, int optname, void *optval, socklen_t *optlen);

/** Sets a socket option, SCION_SO_DEBUG or one of the underlying socket (scion_setsockopt()). */
[[nodiscard]] Error socket_setsockopt(Socket &socket, int level, int optname, const void *optval, socklen_t optlen);

/** Gets the address and the ISD-AS of a bound socket (scion_getsockname()). addr and ia may be nullptr. */
[[nodiscard]] Error socket_getsockname(const Socket &socket, sockaddr *addr, socklen_t *addrlen, scion_ia *ia);

/**
 * Sets the path policy of a socket (scion_setsockpolicy()). The cached paths are dropped, the paths of a connected
 * socket are fetched again.
 */
[[nodiscard]] Error socket_set_policy(Socket &socket, const scion_policy &policy);

} // namespace scion
