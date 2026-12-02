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

// The C++ API: sockets, SCMP errors and timestamps.

#include "scion/scion.hpp"

#include <array>
#include <cassert>
#include <memory>
#include <new>
#include <string>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <utility>

#ifdef __linux__
#include <linux/errqueue.h>
#endif

#include "api/access.hpp"
#include "common/path_collection.hpp"
#include "data_plane/scmp.hpp"
#include "data_plane/selector.hpp"
#include "data_plane/socket.hpp"
#include "data_plane/timestamp.hpp"
#include "scion/scion.h"
#include "scion/scion_scmp.h"
#include "scion/scion_selector.h"
#include "scion/scion_timestamp.h"

namespace scion::api
{

namespace detail
{

/** The functions of the C++ API that a socket calls. They are on the heap, the socket keeps pointers to them. */
struct SocketCallbacks {
	Policy policy;
	Selector selector;
	ScmpErrorHandler scmp_error_handler;
};

} // namespace detail

namespace
{

static_assert(static_cast<int>(TimestampLevel::Kernel) == SCION_TIMESTAMP_KERNEL);
static_assert(static_cast<int>(TimestampLevel::Hardware) == SCION_TIMESTAMP_HARDWARE);
static_assert(static_cast<int>(ScmpType::InternalConnectivityDown) == SCION_SCMP_TYPE_INTERNAL_CONNECTIVITY_DOWN);
static_assert(static_cast<int>(ScmpType::TracerouteReply) == SCION_SCMP_TYPE_TRACEROUTE_REPLY);

// The result of a function of the library that returns the number of bytes or a negative error code.
Result<std::size_t> to_size(ssize_t ret) noexcept
{
	if (ret < 0) {
		return unexpected_error(static_cast<int>(ret));
	}
	return static_cast<std::size_t>(ret);
}

Timestamp to_timestamp(const scion_timestamp &timestamp) noexcept
{
	return { .level = static_cast<TimestampLevel>(timestamp.level),
		.time = std::chrono::seconds(timestamp.time.tv_sec) + std::chrono::nanoseconds(timestamp.time.tv_nsec) };
}

ScmpError to_scmp_error(const scion_scmp_error &error)
{
	ScmpError converted;
	converted.type = static_cast<ScmpType>(error.type);
	converted.code = error.code;
	switch (error.type) {
	case SCION_SCMP_TYPE_PACKET_TOO_BIG:
		converted.info = ScmpError::PacketTooBig{ .mtu = error.info.packet_too_big.mtu };
		break;
	case SCION_SCMP_TYPE_PARAMETER_PROBLEM:
		converted.info = ScmpError::ParameterProblem{ .pointer = error.info.parameter_problem.pointer };
		break;
	case SCION_SCMP_TYPE_EXTERNAL_INTERFACE_DOWN:
		converted.info = ScmpError::ExternalInterfaceDown{ .ia = Ia(error.info.external_interface_down.ia),
			.interface = error.info.external_interface_down.interface };
		break;
	case SCION_SCMP_TYPE_INTERNAL_CONNECTIVITY_DOWN:
		converted.info = ScmpError::InternalConnectivityDown{ .ia = Ia(error.info.internal_connectivity_down.ia),
			.ingress_interface = error.info.internal_connectivity_down.ingress_interface,
			.egress_interface = error.info.internal_connectivity_down.egress_interface };
		break;
	default:
		// The other types carry no further information
		break;
	}
	if (error.packet != nullptr) {
		converted.packet = std::as_bytes(std::span<const std::uint8_t>(error.packet, error.packet_length));
	}
	return converted;
}

scion_scmp_error to_c_scmp_error(const ScmpError &error) noexcept
{
	scion_scmp_error converted{};
	converted.type = static_cast<scion_scmp_type>(error.type);
	converted.code = error.code;
	if (const auto *info = std::get_if<ScmpError::PacketTooBig>(&error.info)) {
		converted.info.packet_too_big.mtu = info->mtu;
	} else if (const auto *info = std::get_if<ScmpError::ParameterProblem>(&error.info)) {
		converted.info.parameter_problem.pointer = info->pointer;
	} else if (const auto *info = std::get_if<ScmpError::ExternalInterfaceDown>(&error.info)) {
		converted.info.external_interface_down.ia = info->ia.value();
		converted.info.external_interface_down.interface = info->interface;
	} else if (const auto *info = std::get_if<ScmpError::InternalConnectivityDown>(&error.info)) {
		converted.info.internal_connectivity_down.ia = info->ia.value();
		converted.info.internal_connectivity_down.ingress_interface = info->ingress_interface;
		converted.info.internal_connectivity_down.egress_interface = info->egress_interface;
	}
	return converted;
}

::scion_path *call_api_selector(::scion_path_collection *paths, const ::scion_path *current, void *ctx)
{
	if (paths == nullptr) {
		return nullptr;
	}

	const PathCollection borrowed = detail::Access::borrow(paths);
	std::optional<PathView> current_view;
	if (current != nullptr) {
		// The selector gets the paths of the socket, which are not const
		current_view = detail::Access::view(const_cast<::scion_path *>(current));
	}

	const std::optional<PathView> chosen = (*static_cast<const Selector *>(ctx))(borrowed, current_view);
	return chosen ? detail::Access::native(*chosen) : nullptr;
}

void call_api_scmp_error_handler(const scion_scmp_error *error, void *ctx)
{
	(*static_cast<const ScmpErrorHandler *>(ctx))(to_scmp_error(*error));
}

// The buffers of a message, at most SCION_IOV_MAX
template <class Byte>
bool fill_iov(std::span<const std::span<Byte>> buffers, std::array<iovec, SCION_IOV_MAX> &iov) noexcept
{
	if (buffers.size() > iov.size()) {
		return false;
	}
	for (std::size_t i = 0; i < buffers.size(); i++) {
		iov[i].iov_base = const_cast<std::byte *>(buffers[i].data());
		iov[i].iov_len = buffers[i].size();
	}
	return true;
}

} // namespace

std::string ScmpError::to_string() const
{
	const scion_scmp_error error = to_c_scmp_error(*this);
	std::array<char, SCION_SCMP_ERROR_STRLEN> text{};
	// The text is cut if it is too long, which SCION_SCMP_ERROR_STRLEN prevents
	(void)scion::scmp_error_str(error, text.data(), text.size());
	return std::string(text.data());
}

Result<void> set_hardware_timestamping(std::string_view interface_name, bool enable)
{
	return to_result(scion::set_hwtimestamping(std::string(interface_name).c_str(), enable));
}

void Socket::Deleter::operator()(struct ::scion_socket *socket) const noexcept
{
	scion::SocketDeleter{}(socket);
}

void Socket::CallbacksDeleter::operator()(detail::SocketCallbacks *callbacks) const noexcept
{
	delete callbacks;
}

Socket::Socket(std::unique_ptr<struct ::scion_socket, Deleter> socket,
	std::unique_ptr<detail::SocketCallbacks, CallbacksDeleter> callbacks) noexcept
	: callbacks_(std::move(callbacks)), socket_(std::move(socket))
{
}

Socket::Socket(Socket &&other) noexcept = default;
Socket &Socket::operator=(Socket &&other) noexcept = default;
Socket::~Socket() = default;

Result<Socket> Socket::open(const Network &network, AddressFamily family, SocketType type, Protocol protocol)
{
	std::unique_ptr<detail::SocketCallbacks, CallbacksDeleter> callbacks(new (std::nothrow) detail::SocketCallbacks);
	if (callbacks == nullptr) {
		return std::unexpected(Error::MemAllocFail);
	}

	auto socket = scion::socket_open(static_cast<scion_addr_family>(family), static_cast<int>(type),
		static_cast<scion_proto>(protocol), &detail::Access::native(network));
	if (!socket) {
		return unexpected_error(socket.error());
	}
	return Socket(std::unique_ptr<struct ::scion_socket, Deleter>(socket->release()), std::move(callbacks));
}

Result<Socket> Socket::open(AddressFamily family, SocketType type, Protocol protocol)
{
	std::unique_ptr<detail::SocketCallbacks, CallbacksDeleter> callbacks(new (std::nothrow) detail::SocketCallbacks);
	if (callbacks == nullptr) {
		return std::unexpected(Error::MemAllocFail);
	}

	auto socket = scion::socket_open(
		static_cast<scion_addr_family>(family), static_cast<int>(type), static_cast<scion_proto>(protocol), nullptr);
	if (!socket) {
		return unexpected_error(socket.error());
	}
	return Socket(std::unique_ptr<struct ::scion_socket, Deleter>(socket->release()), std::move(callbacks));
}

Result<void> Socket::bind(const SocketAddress &address)
{
	if (address.native_length() == 0) {
		return std::unexpected(Error::AddrFamilyUnknown);
	}
	return to_result(scion::socket_bind(*socket_, address.native(), address.native_length()));
}

Result<void> Socket::connect(const SocketAddress &address, Ia ia)
{
	if (address.native_length() == 0) {
		return std::unexpected(Error::AddrFamilyUnknown);
	}
	return to_result(scion::socket_connect(*socket_, address.native(), address.native_length(), ia.value()));
}

Result<std::size_t> Socket::send(std::span<const std::byte> data, int flags)
{
	if (socket_->network == nullptr) {
		return std::unexpected(Error::NetworkUnknown);
	}
	const std::array<std::span<const std::byte>, 1> buffers{ data };
	return send_message(buffers, flags);
}

namespace
{

Result<std::size_t> send_one(struct ::scion_socket &socket, std::span<const std::byte> data, int flags,
	const SocketAddress *address, scion_ia ia, ::scion_path *path)
{
	iovec iov{};
	iov.iov_base = const_cast<std::byte *>(data.data());
	iov.iov_len = data.size();

	msghdr msg{};
	if (address != nullptr) {
		msg.msg_name = const_cast<sockaddr *>(address->native());
		msg.msg_namelen = address->native_length();
	}
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;

	return to_size(scion::socket_sendmsg(socket, msg, flags, ia, path));
}

} // namespace

Result<std::size_t> Socket::send_to(std::span<const std::byte> data, const SocketAddress &address, Ia ia, int flags)
{
	if (address.native_length() == 0) {
		return std::unexpected(Error::AddrFamilyUnknown);
	}
	return send_one(*socket_, data, flags, &address, ia.value(), nullptr);
}

Result<std::size_t> Socket::send_to(
	std::span<const std::byte> data, const SocketAddress &address, Ia ia, PathView path, int flags)
{
	if (address.native_length() == 0) {
		return std::unexpected(Error::AddrFamilyUnknown);
	}
	return send_one(*socket_, data, flags, &address, ia.value(), detail::Access::native(path));
}

Result<std::size_t> Socket::send_message(std::span<const std::span<const std::byte>> buffers, int flags)
{
	std::array<iovec, SCION_IOV_MAX> iov;
	if (!fill_iov(buffers, iov)) {
		return std::unexpected(Error::MsgTooLarge);
	}

	msghdr msg{};
	msg.msg_iov = iov.data();
	msg.msg_iovlen = static_cast<decltype(msg.msg_iovlen)>(buffers.size());

	return to_size(scion::socket_sendmsg(*socket_, msg, flags, 0, nullptr));
}

Result<std::size_t> Socket::receive(std::span<std::byte> buffer, int flags)
{
	iovec iov{};
	iov.iov_base = buffer.data();
	iov.iov_len = buffer.size();

	msghdr msg{};
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;

	return to_size(scion::socket_recvmsg(*socket_, msg, flags, nullptr, nullptr));
}

namespace
{

Result<ReceivedFrom> receive_one(
	struct ::scion_socket &socket, std::span<std::byte> buffer, int flags, ::scion_path *path)
{
	iovec iov{};
	iov.iov_base = buffer.data();
	iov.iov_len = buffer.size();

	sockaddr_storage sender{};
	msghdr msg{};
	msg.msg_name = &sender;
	msg.msg_namelen = sizeof(sender);
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;

	scion_ia ia = 0;
	const ssize_t ret = scion::socket_recvmsg(socket, msg, flags, &ia, path);
	if (ret < 0) {
		return unexpected_error(static_cast<int>(ret));
	}

	ReceivedFrom received;
	received.size = static_cast<std::size_t>(ret);
	received.ia = Ia(ia);
	if (auto address = SocketAddress::from_native(reinterpret_cast<const sockaddr *>(&sender), msg.msg_namelen)) {
		received.address = *address;
	}
	return received;
}

} // namespace

Result<ReceivedFrom> Socket::receive_from(std::span<std::byte> buffer, int flags)
{
	return receive_one(*socket_, buffer, flags, nullptr);
}

Result<ReceivedFrom> Socket::receive_from(std::span<std::byte> buffer, Path &path, int flags)
{
	return receive_one(*socket_, buffer, flags, detail::Access::native(path.view()));
}

Result<std::size_t> Socket::receive_message(std::span<const std::span<std::byte>> buffers, int flags)
{
	std::array<iovec, SCION_IOV_MAX> iov;
	if (!fill_iov(buffers, iov)) {
		return std::unexpected(Error::MsgTooLarge);
	}

	msghdr msg{};
	msg.msg_iov = iov.data();
	msg.msg_iovlen = static_cast<decltype(msg.msg_iovlen)>(buffers.size());

	return to_size(scion::socket_recvmsg(*socket_, msg, flags, nullptr, nullptr));
}

Result<TimestampedReceive> Socket::receive_timestamped(std::span<std::byte> buffer, int flags)
{
	// The control message with the timestamps of the kernel. The union gives the buffer the alignment of a control
	// message header.
	union {
#ifdef __linux__
		char buf[CMSG_SPACE(sizeof(scm_timestamping))];
#else
		// Only Linux has timestamps of the kernel
		char buf[CMSG_SPACE(0)];
#endif
		cmsghdr align;
	} control{};

	iovec iov{};
	iov.iov_base = buffer.data();
	iov.iov_len = buffer.size();

	msghdr msg{};
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	msg.msg_control = control.buf;
	msg.msg_controllen = sizeof(control.buf);

	const ssize_t ret = scion::socket_recvmsg(*socket_, msg, flags, nullptr, nullptr);
	if (ret < 0) {
		return unexpected_error(static_cast<int>(ret));
	}

	scion_timestamp timestamp{};
	const int err = scion::timestamp_get_rx(*socket_, msg, timestamp);
	if (err != 0) {
		return unexpected_error(err);
	}
	return TimestampedReceive{ .size = static_cast<std::size_t>(ret), .timestamp = to_timestamp(timestamp) };
}

Result<void> Socket::set_timestamp_level(TimestampLevel level)
{
	return to_result(scion::timestamp_set_level(*socket_, static_cast<scion_timestamp_level>(level)));
}

Result<Timestamp> Socket::transmit_timestamp(std::chrono::milliseconds timeout)
{
	scion_timestamp timestamp{};
	const int err = scion::timestamp_get_tx(*socket_, timestamp, static_cast<int>(timeout.count()));
	if (err != 0) {
		return unexpected_error(err);
	}
	return to_timestamp(timestamp);
}

Result<void> Socket::get_option_bytes(int level, int name, void *value, socklen_t *length) const
{
	return to_result(scion::socket_getsockopt(*socket_, level, name, value, length));
}

Result<void> Socket::set_option_bytes(int level, int name, const void *value, socklen_t length)
{
	return to_result(scion::socket_setsockopt(*socket_, level, name, value, length));
}

void Socket::set_debug(bool enable) noexcept
{
	socket_->debug = enable;
}

bool Socket::debug() const noexcept
{
	return socket_->debug;
}

Result<void> Socket::set_receive_timeout(std::chrono::microseconds timeout)
{
	timeval value{};
	value.tv_sec = static_cast<time_t>(timeout.count() / 1000000);
	value.tv_usec = static_cast<suseconds_t>(timeout.count() % 1000000);
	return set_option(SOL_SOCKET, SO_RCVTIMEO, value);
}

Result<void> Socket::set_policy(Policy policy)
{
	callbacks_->policy = std::move(policy);
	return to_result(scion::socket_set_policy(*socket_, detail::Access::c_policy(callbacks_->policy)));
}

void Socket::set_selector(Selector selector)
{
	callbacks_->selector = std::move(selector);
	if (callbacks_->selector) {
		socket_->selector = { .fn = call_api_selector, .ctx = &callbacks_->selector };
	} else {
		socket_->selector = scion::default_selector();
	}
}

void Socket::set_scmp_error_handler(ScmpErrorHandler handler)
{
	callbacks_->scmp_error_handler = std::move(handler);
	if (callbacks_->scmp_error_handler) {
		socket_->scmp_error_handler = { .fn = call_api_scmp_error_handler, .ctx = &callbacks_->scmp_error_handler };
	} else {
		socket_->scmp_error_handler = {};
	}
}

Result<SocketAddress> Socket::local_address() const
{
	sockaddr_storage address{};
	socklen_t length = sizeof(address);
	const int err = scion::socket_getsockname(*socket_, reinterpret_cast<sockaddr *>(&address), &length, nullptr);
	if (err != 0) {
		return unexpected_error(err);
	}
	return SocketAddress::from_native(reinterpret_cast<const sockaddr *>(&address), length);
}

Result<Ia> Socket::local_ia() const
{
	scion_ia ia = 0;
	const int err = scion::socket_getsockname(*socket_, nullptr, nullptr, &ia);
	if (err != 0) {
		return unexpected_error(err);
	}
	return Ia(ia);
}

int Socket::native_handle() const noexcept
{
	return socket_->socket_fd;
}

} // namespace scion::api
