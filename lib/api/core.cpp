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

// The C++ API: errors, addresses, topology and network.

#include "scion/scion.hpp"

#include <arpa/inet.h>
#include <array>
#include <cstring>
#include <memory>
#include <new>
#include <string>
#include <utility>

#include "api/access.hpp"
#include "common/isd_as.hpp"
#ifndef ESP_PLATFORM
#include "control_plane/control_service/bootstrapper.hpp"
#endif
#include "control_plane/network.hpp"
#include "control_plane/network_trcs.hpp"
#include "control_plane/path_collection.hpp"
#include "control_plane/topology.hpp"
#include "error.hpp"
#include "scion/scion.h"

namespace scion::api
{

// The errors of the API are the ones of the C API
static_assert(static_cast<int>(Error::Generic) == SCION_ERR_GENERIC);
static_assert(static_cast<int>(Error::NoPaths) == SCION_ERR_NO_PATHS);
static_assert(static_cast<int>(Error::WouldBlock) == SCION_ERR_WOULD_BLOCK);
static_assert(static_cast<int>(Error::SrcAddrUnknown) == SCION_ERR_SRC_ADDR_UNKNOWN);
static_assert(static_cast<int>(Error::NoTimestamp) == SCION_ERR_NO_TIMESTAMP);
static_assert(static_cast<int>(Error::QuicClosed) == SCION_ERR_QUIC_CLOSED);
static_assert(static_cast<int>(Error::Timeout) == SCION_ERR_TIMEOUT);
static_assert(static_cast<int>(Error::TrcInvalid) == SCION_ERR_TRC_INVALID);
static_assert(static_cast<int>(Error::NotEnoughData) == SCION_ERR_NOT_ENOUGH_DATA);
static_assert(static_cast<int>(Error::SignatureInvalid) == SCION_ERR_SIGNATURE_INVALID);
static_assert(static_cast<int>(AddressFamily::Ipv4) == SCION_AF_INET);
static_assert(static_cast<int>(AddressFamily::Ipv6) == SCION_AF_INET6);

const char *error_message(Error error) noexcept
{
	return scion::strerror(static_cast<int>(error));
}

Result<Ia> Ia::parse(std::string_view text)
{
	auto ia = scion::ia_parse(text);
	if (!ia) {
		return unexpected_error(ia.error());
	}
	return Ia(*ia);
}

std::string Ia::to_string() const
{
	return scion::ia_to_string(value_);
}

Result<SocketAddress> SocketAddress::parse(std::string_view ip, std::uint16_t port)
{
	// inet_pton() needs a terminated string
	std::array<char, INET6_ADDRSTRLEN> text{};
	if (ip.size() >= text.size()) {
		return std::unexpected(Error::AddrInvalid);
	}
	std::memcpy(text.data(), ip.data(), ip.size());

	SocketAddress address;
	auto *in = reinterpret_cast<sockaddr_in *>(&address.storage_);
	auto *in6 = reinterpret_cast<sockaddr_in6 *>(&address.storage_);
	if (inet_pton(AF_INET, text.data(), &in->sin_addr) == 1) {
		in->sin_family = AF_INET;
		in->sin_port = htons(port);
		address.length_ = sizeof(sockaddr_in);
	} else if (inet_pton(AF_INET6, text.data(), &in6->sin6_addr) == 1) {
		in6->sin6_family = AF_INET6;
		in6->sin6_port = htons(port);
		address.length_ = sizeof(sockaddr_in6);
	} else {
		return std::unexpected(Error::AddrInvalid);
	}
	return address;
}

SocketAddress SocketAddress::any(AddressFamily family, std::uint16_t port) noexcept
{
	SocketAddress address;
	if (family == AddressFamily::Ipv4) {
		auto *in = reinterpret_cast<sockaddr_in *>(&address.storage_);
		in->sin_family = AF_INET;
		in->sin_addr.s_addr = htonl(INADDR_ANY);
		in->sin_port = htons(port);
		address.length_ = sizeof(sockaddr_in);
	} else {
		auto *in6 = reinterpret_cast<sockaddr_in6 *>(&address.storage_);
		in6->sin6_family = AF_INET6;
		in6->sin6_addr = in6addr_any;
		in6->sin6_port = htons(port);
		address.length_ = sizeof(sockaddr_in6);
	}
	return address;
}

Result<SocketAddress> SocketAddress::from_native(const sockaddr *address, socklen_t length)
{
	if (address == nullptr) {
		return std::unexpected(Error::AddrInvalid);
	}
	if (address->sa_family != AF_INET && address->sa_family != AF_INET6) {
		return std::unexpected(Error::AddrFamilyUnknown);
	}
	if (length != (address->sa_family == AF_INET ? sizeof(sockaddr_in) : sizeof(sockaddr_in6))) {
		return std::unexpected(Error::AddrInvalid);
	}

	SocketAddress copy;
	std::memcpy(&copy.storage_, address, length);
	copy.length_ = length;
	return copy;
}

std::optional<AddressFamily> SocketAddress::family() const noexcept
{
	if (length_ == 0) {
		return std::nullopt;
	}
	return storage_.ss_family == AF_INET ? AddressFamily::Ipv4 : AddressFamily::Ipv6;
}

std::uint16_t SocketAddress::port() const noexcept
{
	if (length_ == 0) {
		return 0;
	}
	if (storage_.ss_family == AF_INET) {
		return ntohs(reinterpret_cast<const sockaddr_in *>(&storage_)->sin_port);
	}
	return ntohs(reinterpret_cast<const sockaddr_in6 *>(&storage_)->sin6_port);
}

std::string SocketAddress::to_string() const
{
	if (length_ == 0) {
		return {};
	}

	std::array<char, INET6_ADDRSTRLEN> ip{};
	if (storage_.ss_family == AF_INET) {
		(void)inet_ntop(AF_INET, &reinterpret_cast<const sockaddr_in *>(&storage_)->sin_addr, ip.data(), ip.size());
		return std::string(ip.data()) + ":" + std::to_string(port());
	}
	(void)inet_ntop(AF_INET6, &reinterpret_cast<const sockaddr_in6 *>(&storage_)->sin6_addr, ip.data(), ip.size());
	return "[" + std::string(ip.data()) + "]:" + std::to_string(port());
}

bool operator==(const SocketAddress &a, const SocketAddress &b) noexcept
{
	if (a.length_ != b.length_) {
		return false;
	}
	if (a.length_ == 0) {
		return true;
	}
	if (a.storage_.ss_family == AF_INET) {
		const auto &in_a = reinterpret_cast<const sockaddr_in &>(a.storage_);
		const auto &in_b = reinterpret_cast<const sockaddr_in &>(b.storage_);
		return in_b.sin_family == AF_INET && in_a.sin_port == in_b.sin_port
			   && in_a.sin_addr.s_addr == in_b.sin_addr.s_addr;
	}
	const auto &in6_a = reinterpret_cast<const sockaddr_in6 &>(a.storage_);
	const auto &in6_b = reinterpret_cast<const sockaddr_in6 &>(b.storage_);
	return in6_b.sin6_family == AF_INET6 && in6_a.sin6_port == in6_b.sin6_port
		   && std::memcmp(&in6_a.sin6_addr, &in6_b.sin6_addr, sizeof(in6_a.sin6_addr)) == 0;
}

void Topology::Deleter::operator()(::scion_topology *topology) const noexcept
{
	delete topology;
}

Result<Topology> Topology::from_file(std::string_view path)
{
	auto topology = scion::topology_from_file(std::string(path).c_str());
	if (!topology) {
		return unexpected_error(topology.error());
	}

	std::unique_ptr<::scion_topology, Deleter> owned(new (std::nothrow)::scion_topology(std::move(*topology)));
	if (owned == nullptr) {
		return std::unexpected(Error::MemAllocFail);
	}
	return Topology(std::move(owned));
}

Result<Topology> Topology::from_endhost_api(std::string_view url, Ia ia)
{
	return endhost_api_topology(url, ia, nullptr);
}

Result<Topology> Topology::from_endhost_api(std::string_view url, Ia ia, std::string_view ca_file)
{
	return endhost_api_topology(url, ia, std::string(ca_file).c_str());
}

Result<Topology> Topology::endhost_api_topology(std::string_view url, Ia ia, const char *ca_file)
{
	auto topology = scion::topology_from_endhost_api(url, ia.value(), ca_file);
	if (!topology) {
		return unexpected_error(topology.error());
	}

	std::unique_ptr<::scion_topology, Deleter> owned(new (std::nothrow)::scion_topology(std::move(*topology)));
	if (owned == nullptr) {
		return std::unexpected(Error::MemAllocFail);
	}
	return Topology(std::move(owned));
}

Ia Topology::local_ia() const noexcept
{
	return Ia(topology_->ia);
}

AddressFamily Topology::address_family() const noexcept
{
	return static_cast<AddressFamily>(topology_->local_addr_family);
}

bool Topology::is_core() const noexcept
{
	return scion::topology_is_local_as_core(*topology_);
}

Result<void> bootstrap(std::string_view topology_path)
{
#ifdef ESP_PLATFORM
	// The ESP32 build has no bootstrapper (there is neither a DNS resolver nor libcurl)
	(void)topology_path;
	return std::unexpected(Error::BootstrappingFail);
#else
	return to_result(scion::bootstrap(std::string(topology_path).c_str()));
#endif
}

void Network::Deleter::operator()(struct ::scion_network *network) const noexcept
{
	delete network;
}

Result<Network> Network::create(Topology topology)
{
	std::unique_ptr<struct ::scion_network, Deleter> network(new (std::nothrow) struct ::scion_network);
	if (network == nullptr) {
		return std::unexpected(Error::MemAllocFail);
	}
	// The topology is on the heap, so it stays where it is when the Network is moved
	network->topology = &detail::Access::native(topology);
	return Network(std::move(topology), std::move(network));
}

Result<void> Network::load_trcs(std::string_view directory)
{
	return to_result(scion::network_load_trcs(*network_, std::string(directory).c_str()));
}

Result<PathCollection> Network::fetch_paths(Ia destination, FetchOptions options) const
{
	auto paths = scion::path_collection_fetch(
		*network_, destination.value(), options.debug ? SCION_FETCH_OPT_DEBUG : 0);
	if (!paths) {
		return unexpected_error(paths.error());
	}
	return detail::Access::own(paths->release());
}

} // namespace scion::api
