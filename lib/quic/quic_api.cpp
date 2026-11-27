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

// The C++ API of the QUIC client (scion/quic.hpp).

#include "scion/quic.hpp"

#include <new>
#include <utility>

#include "api/access.hpp"
#include "quic/quic.hpp"
#include "scion/scion_quic.h"

namespace scion::api::quic
{

void Connection::Closer::operator()(::scion_quic_conn *conn) const noexcept
{
	scion::quic::ConnCloser{}(conn);
}

Connection::Connection(std::unique_ptr<Policy> policy, std::unique_ptr<::scion_quic_conn, Closer> conn) noexcept
	: policy_(std::move(policy)), conn_(std::move(conn))
{
}

Connection::Connection(Connection &&other) noexcept = default;
Connection &Connection::operator=(Connection &&other) noexcept = default;
Connection::~Connection() = default;

Result<Connection> Connection::connect(
	const Network &network, const SocketAddress &address, Ia ia, const Config &config)
{
	if (config.alpn.empty() || address.native_length() == 0) {
		return std::unexpected(Error::Generic);
	}

	// The socket keeps a pointer to the policy, so it is on the heap
	std::unique_ptr<Policy> policy(new (std::nothrow) Policy(config.policy));
	if (policy == nullptr) {
		return std::unexpected(Error::MemAllocFail);
	}
	const scion_policy c_policy = detail::Access::c_policy(*policy);

	scion_quic_config c_config{};
	c_config.alpn = config.alpn.c_str();
	c_config.server_name = config.server_name.empty() ? nullptr : config.server_name.c_str();
	c_config.ca_pem = config.ca_pem.empty() ? nullptr : config.ca_pem.c_str();
	c_config.ca_pem_len = config.ca_pem.size();
	if (config.local_address) {
		c_config.local_addr = config.local_address->native();
		c_config.local_addrlen = config.local_address->native_length();
	}
	c_config.policy = &c_policy;
	c_config.debug = config.debug;

	auto conn = scion::quic::conn_connect(
		detail::Access::native(network), address.native(), address.native_length(), ia.value(), c_config);
	if (!conn) {
		return unexpected_error(conn.error());
	}
	return Connection(std::move(policy), std::unique_ptr<::scion_quic_conn, Closer>(conn->release()));
}

int Connection::native_handle() const noexcept
{
	return scion::quic::conn_fd(*conn_);
}

std::optional<std::chrono::milliseconds> Connection::timeout() const
{
	const int timeout = scion::quic::conn_timeout(*conn_);
	if (timeout < 0) {
		return std::nullopt;
	}
	return std::chrono::milliseconds(timeout);
}

Result<void> Connection::process()
{
	return to_result(scion::quic::conn_process(*conn_));
}

Result<void> Connection::wait(std::optional<std::chrono::milliseconds> timeout)
{
	const int timeout_ms = timeout ? static_cast<int>(timeout->count()) : -1;
	return to_result(scion::quic::conn_wait(*conn_, timeout_ms));
}

bool Connection::is_established() const noexcept
{
	return scion::quic::conn_is_established(*conn_);
}

Result<std::size_t> Connection::write(std::span<const std::byte> data)
{
	const ssize_t ret = scion::quic::conn_write(*conn_, data.data(), data.size());
	if (ret < 0) {
		return unexpected_error(static_cast<int>(ret));
	}
	return static_cast<std::size_t>(ret);
}

Result<void> Connection::shutdown()
{
	return to_result(scion::quic::conn_shutdown(*conn_));
}

Result<std::size_t> Connection::read(std::span<std::byte> buffer)
{
	const ssize_t ret = scion::quic::conn_read(*conn_, buffer.data(), buffer.size());
	if (ret < 0) {
		return unexpected_error(static_cast<int>(ret));
	}
	return static_cast<std::size_t>(ret);
}

} // namespace scion::api::quic
