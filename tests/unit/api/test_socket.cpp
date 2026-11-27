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

// Tests of the C++ API (scion/scion.hpp): sockets, SCMP errors and timestamps. The sockets are in the local AS of the
// topology minimal.json and use loopback addresses, a path within the local AS is empty and needs no control service.

#include "testing.hpp"

#include <array>
#include <chrono>
#include <cstddef>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <unistd.h>
#include <utility>
#include <vector>

#include <scion/scion.hpp>

namespace api = scion::api;
using namespace std::chrono_literals;

namespace
{

struct ApiSocketFixture {
	api::Network network = make_network();

	static api::Network make_network()
	{
		auto topology = api::Topology::from_file(test_topology_path("minimal.json"));
		REQUIRE(topology.has_value());
		auto network = api::Network::create(std::move(*topology));
		REQUIRE(network.has_value());
		return std::move(*network);
	}

	/** An IPv4 socket of the network, bound to an ephemeral loopback port, which waits 2 s for packets. */
	api::Socket bound_socket(
		api::SocketType type = api::SocketType::Datagram, api::Protocol protocol = api::Protocol::Udp)
	{
		auto socket = api::Socket::open(network, api::AddressFamily::Ipv4, type, protocol);
		REQUIRE(socket.has_value());
		REQUIRE(socket->bind(*api::SocketAddress::parse("127.0.0.1", 0)).has_value());
		REQUIRE(socket->set_receive_timeout(2s).has_value());
		return std::move(*socket);
	}
};

api::SocketAddress local_address(const api::Socket &socket)
{
	auto address = socket.local_address();
	REQUIRE(address.has_value());
	return *address;
}

std::string as_string(std::span<const std::byte> bytes)
{
	return std::string(reinterpret_cast<const char *>(bytes.data()), bytes.size());
}

} // namespace

TEST_CASE_FIXTURE(ApiSocketFixture, "api: socket_open_errors")
{
	CHECK(api::Socket::open(network, api::AddressFamily::Ipv6).error() == api::Error::NetworkAddrFamilyMismatch);
	CHECK(api::Socket::open(network, api::AddressFamily::Ipv4, api::SocketType::Datagram, api::Protocol::Scmp).error()
		  == api::Error::ProtoIncompatible);
	CHECK(api::Socket::open(network, api::AddressFamily::Ipv4, api::SocketType::Raw, api::Protocol::Scmp).has_value());
}

TEST_CASE("api: socket_without_network")
{
	auto socket = api::Socket::open(api::AddressFamily::Ipv4);
	REQUIRE(socket.has_value());

	const auto destination = *api::SocketAddress::parse("127.0.0.1", 30000);
	CHECK(socket->send(api::as_bytes("x")).error() == api::Error::NetworkUnknown);
	CHECK(socket->send_to(api::as_bytes("x"), destination, api::Ia()).error() == api::Error::NetworkUnknown);
	CHECK(socket->connect(destination, api::Ia()).error() == api::Error::NetworkUnknown);

	// Binding works, but without a network the socket has no ISD-AS
	CHECK(socket->bind(*api::SocketAddress::parse("127.0.0.1", 0)).has_value());
	CHECK(local_address(*socket).port() != 0);
	CHECK(socket->local_ia().error() == api::Error::NetworkUnknown);
}

TEST_CASE_FIXTURE(ApiSocketFixture, "api: socket_bind")
{
	auto socket = api::Socket::open(network, api::AddressFamily::Ipv4);
	REQUIRE(socket.has_value());
	CHECK(socket->local_address().error() == api::Error::NotBound);
	CHECK(socket->local_ia().error() == api::Error::NotBound);
	CHECK(socket->native_handle() >= 0);

	CHECK(socket->bind(api::SocketAddress()).error() == api::Error::AddrFamilyUnknown);
	CHECK(socket->bind(*api::SocketAddress::parse("::1", 0)).error() == api::Error::AddrFamilyMismatch);
	REQUIRE(socket->bind(*api::SocketAddress::parse("127.0.0.1", 0)).has_value());
	CHECK(socket->bind(*api::SocketAddress::parse("127.0.0.1", 0)).error() == api::Error::AlreadyBound);

	const api::SocketAddress address = local_address(*socket);
	CHECK(address.family() == api::AddressFamily::Ipv4);
	CHECK(address.to_string().starts_with("127.0.0.1:"));
	CHECK(address.port() != 0);
	CHECK(socket->local_ia() == network.local_ia());

	// A moved socket is the same socket
	const int fd = socket->native_handle();
	api::Socket moved = std::move(*socket);
	CHECK(moved.native_handle() == fd);
	CHECK(local_address(moved) == address);
}

TEST_CASE_FIXTURE(ApiSocketFixture, "api: socket_round_trip")
{
	api::Socket server = bound_socket();
	api::Socket client = bound_socket();
	const api::SocketAddress server_address = local_address(server);

	CHECK(client.send(api::as_bytes("hello")).error() == api::Error::NotConnected);
	REQUIRE(client.connect(server_address, network.local_ia()).has_value());
	auto sent = client.send(api::as_bytes("hello"));
	REQUIRE(sent.has_value());
	CHECK(*sent == 5);

	// The server answers over the reversed path of the packet
	auto path = api::Path::create();
	REQUIRE(path.has_value());
	std::array<std::byte, 64> buffer{};
	auto received = server.receive_from(buffer, *path);
	REQUIRE(received.has_value());
	CHECK(received->size == 5);
	CHECK(as_string(std::span(buffer).first(received->size)) == "hello");
	CHECK(received->address == local_address(client));
	CHECK(received->ia == network.local_ia());
	CHECK(path->view().is_empty());

	REQUIRE(path->reverse().has_value());
	auto answered = server.send_to(std::span(buffer).first(received->size), received->address, received->ia, *path);
	REQUIRE(answered.has_value());
	CHECK(*answered == 5);

	std::array<char, 64> answer{};
	auto size = client.receive(std::as_writable_bytes(std::span(answer)));
	REQUIRE(size.has_value());
	CHECK(std::string_view(answer.data(), *size) == "hello");
}

TEST_CASE_FIXTURE(ApiSocketFixture, "api: socket_send_to_without_path")
{
	api::Socket server = bound_socket();
	api::Socket client = bound_socket();

	// The paths to the destination are fetched with the first packet
	CHECK(client.send_to(api::as_bytes("one"), local_address(server), network.local_ia()) == 3U);
	CHECK(client.send_to(api::as_bytes("two!"), local_address(server), network.local_ia()) == 4U);
	CHECK(client.send_to(api::as_bytes("x"), api::SocketAddress(), network.local_ia()).error()
		  == api::Error::AddrFamilyUnknown);

	std::array<std::byte, 16> buffer{};
	auto first = server.receive_from(buffer);
	REQUIRE(first.has_value());
	CHECK(as_string(std::span(buffer).first(first->size)) == "one");
	CHECK(first->address == local_address(client));
	CHECK(server.receive(buffer) == 4U);

	// A path to another AS is rejected
	auto paths = network.fetch_paths(network.local_ia());
	REQUIRE(paths.has_value());
	CHECK(
		client.send_to(api::as_bytes("x"), local_address(server), *api::Ia::parse("1-ff00:0:112"), (*paths)[0]).error()
		== api::Error::DstMismatch);
}

TEST_CASE_FIXTURE(ApiSocketFixture, "api: socket_messages")
{
	api::Socket server = bound_socket();
	api::Socket client = bound_socket();
	REQUIRE(client.connect(local_address(server), network.local_ia()).has_value());

	const std::array<std::span<const std::byte>, 2> chunks{ api::as_bytes("Hello, "), api::as_bytes("SCION!") };
	CHECK(client.send_message(chunks) == 13U);

	std::array<std::byte, 4> first{};
	std::array<std::byte, 4> second{};
	std::array<std::byte, 16> third{};
	const std::array<std::span<std::byte>, 3> buffers{ first, second, third };
	CHECK(server.receive_message(buffers) == 13U);
	CHECK(as_string(first) == "Hell");
	CHECK(as_string(second) == "o, S");
	CHECK(as_string(std::span(third).first(5)) == "CION!");

	const std::vector<std::span<const std::byte>> too_many(65, api::as_bytes("x"));
	CHECK(client.send_message(too_many).error() == api::Error::MsgTooLarge);
}

TEST_CASE_FIXTURE(ApiSocketFixture, "api: socket_receive_timeout")
{
	api::Socket socket = bound_socket();
	REQUIRE(socket.set_receive_timeout(20ms).has_value());
	std::array<std::byte, 16> buffer{};
	CHECK(socket.receive(buffer).error() == api::Error::WouldBlock);
	CHECK(socket.receive(buffer, MSG_DONTWAIT).error() == api::Error::WouldBlock);
}

TEST_CASE_FIXTURE(ApiSocketFixture, "api: socket_options")
{
	api::Socket socket = bound_socket();

	CHECK(socket.get_option<int>(SOL_SOCKET, SO_ERROR) == 0);
	REQUIRE(socket.set_option(SOL_SOCKET, SO_BROADCAST, 1).has_value());
	CHECK(socket.get_option<int>(SOL_SOCKET, SO_BROADCAST) == 1);
	CHECK(socket.set_option(SOL_SOCKET, 12345, 1).error() == api::Error::SockOptInvalid);
	CHECK(socket.get_option<int>(SOL_SOCKET, 12345).error() == api::Error::SockOptInvalid);

	CHECK_FALSE(socket.debug());
	socket.set_debug(true);
	CHECK(socket.debug());
	socket.set_debug(false);
	CHECK_FALSE(socket.debug());
}

TEST_CASE_FIXTURE(ApiSocketFixture, "api: socket_policy")
{
	api::Socket server = bound_socket();
	api::Socket client = bound_socket();

	// The policy is applied when the paths are fetched
	int calls = 0;
	std::size_t paths_seen = 0;
	REQUIRE(client
			.set_policy([&](api::PathCollection &paths) {
				calls++;
				paths_seen = paths.size();
			})
			.has_value());
	CHECK(calls == 0);
	REQUIRE(client.connect(local_address(server), network.local_ia()).has_value());
	CHECK(calls == 1);
	CHECK(paths_seen == 1);

	// Setting the policy of a connected socket fetches the paths again
	REQUIRE(client.set_policy(api::policy::highest_mtu()).has_value());
	CHECK(calls == 1);

	// A policy that removes all paths: there are no paths to send over
	CHECK(
		client.set_policy([](api::PathCollection &paths) { paths.filter([](api::PathView) { return false; }); }).error()
		== api::Error::NoPaths);

	// The default policy
	REQUIRE(client.set_policy({}).has_value());
	CHECK(client.send(api::as_bytes("x")) == 1U);
}

TEST_CASE_FIXTURE(ApiSocketFixture, "api: socket_selector")
{
	api::Socket server = bound_socket();
	api::Socket client = bound_socket();
	REQUIRE(client.connect(local_address(server), network.local_ia()).has_value());

	// The selector is called for each packet, and gets the path of the previous packet
	int calls = 0;
	std::optional<api::PathView> previous;
	client.set_selector([&](const api::PathCollection &paths, std::optional<api::PathView> current) {
		calls++;
		previous = current;
		return paths.front();
	});
	CHECK(client.send(api::as_bytes("one")) == 3U);
	CHECK(calls == 1);
	CHECK_FALSE(previous.has_value());
	CHECK(client.send(api::as_bytes("two")) == 3U);
	CHECK(calls == 2);
	REQUIRE(previous.has_value());
	CHECK(previous->is_empty());

	// A selector without a path for the packet
	client.set_selector([](const api::PathCollection &, std::optional<api::PathView>) { return std::nullopt; });
	CHECK(client.send(api::as_bytes("x")).error() == api::Error::NoPaths);

	// The default selector
	client.set_selector({});
	CHECK(client.send(api::as_bytes("x")) == 1U);
}

TEST_CASE_FIXTURE(ApiSocketFixture, "api: socket_scmp_error_handler")
{
	api::Socket client = bound_socket();
	api::Socket scmp = bound_socket(api::SocketType::Raw, api::Protocol::Scmp);
	REQUIRE(client.connect(local_address(scmp), network.local_ia()).has_value());

	std::vector<api::ScmpError> errors;
	std::vector<std::size_t> quoted;
	client.set_scmp_error_handler([&](const api::ScmpError &error) {
		errors.push_back(error);
		quoted.push_back(error.packet.size());
	});

	// Destination unreachable (type 1) with code 4 (port unreachable), no checksum and no quoted packet
	const std::array<std::byte, 8> message{ std::byte{ 1 }, std::byte{ 4 } };
	REQUIRE(scmp.send_to(message, local_address(client), network.local_ia()) == 8U);

	// The SCMP error is not returned as a packet
	REQUIRE(client.set_receive_timeout(200ms).has_value());
	std::array<std::byte, 16> buffer{};
	CHECK(client.receive(buffer).error() == api::Error::WouldBlock);

	REQUIRE(errors.size() == 1);
	CHECK(errors[0].type == api::ScmpType::DestinationUnreachable);
	CHECK(errors[0].code == 4);
	CHECK(std::holds_alternative<std::monostate>(errors[0].info));
	CHECK(quoted[0] == 0);
	CHECK(errors[0].to_string() == "SCMP error: destination unreachable (port unreachable)");

	// Without handler, the SCMP error is ignored
	client.set_scmp_error_handler({});
	REQUIRE(scmp.send_to(message, local_address(client), network.local_ia()) == 8U);
	CHECK(client.receive(buffer).error() == api::Error::WouldBlock);
	CHECK(errors.size() == 1);
}

TEST_CASE("api: scmp_error_to_string")
{
	api::ScmpError error;
	error.type = api::ScmpType::PacketTooBig;
	error.info = api::ScmpError::PacketTooBig{ .mtu = 1280 };
	CHECK(error.to_string() == "SCMP error: packet too big, MTU 1280");

	error.type = api::ScmpType::ParameterProblem;
	error.code = 51; // invalid hop field MAC
	error.info = api::ScmpError::ParameterProblem{ .pointer = 12 };
	CHECK(error.to_string() == "SCMP error: parameter problem (invalid hop field MAC), pointer 12");

	error.type = api::ScmpType::ExternalInterfaceDown;
	error.code = 0;
	error.info = api::ScmpError::ExternalInterfaceDown{ .ia = api::Ia(0x0001ff0000000111), .interface = 3 };
	CHECK(error.to_string() == "SCMP error: external interface down, 1-ff00:0:111 interface 3");

	error.type = api::ScmpType::InternalConnectivityDown;
	error.info = api::ScmpError::InternalConnectivityDown{
		.ia = api::Ia(0x0001ff0000000111), .ingress_interface = 2, .egress_interface = 3
	};
	CHECK(error.to_string() == "SCMP error: internal connectivity down, 1-ff00:0:111 interfaces 2>3");
}

TEST_CASE_FIXTURE(ApiSocketFixture, "api: socket_timestamps")
{
	api::Socket socket = bound_socket();
	CHECK(socket.transmit_timestamp(100ms).error() == api::Error::NoTimestamp);

#ifdef __linux__
	REQUIRE(socket.set_timestamp_level(api::TimestampLevel::Kernel).has_value());
	// The kernel enables the receive timestamps in the background
	(void)usleep(50 * 1000);
	const api::TimestampLevel expected = api::TimestampLevel::Kernel;
#else
	CHECK(socket.set_timestamp_level(api::TimestampLevel::Kernel).error() == api::Error::NotSupported);
	const api::TimestampLevel expected = api::TimestampLevel::User;
#endif

	// The packet goes to the socket itself
	REQUIRE(socket.send_to(api::as_bytes("tick"), local_address(socket), network.local_ia()) == 4U);
	std::array<std::byte, 16> buffer{};
	auto received = socket.receive_timestamped(buffer);
	REQUIRE(received.has_value());
	CHECK(received->size == 4);
	CHECK(received->timestamp.level == expected);

	auto sent = socket.transmit_timestamp(1000ms);
	REQUIRE(sent.has_value());
	CHECK(sent->level == expected);
	CHECK(sent->time > 0ns);
	CHECK(received->timestamp.time >= sent->time);

	// Without kernel timestamps, the time is taken in user space
	REQUIRE(socket.set_timestamp_level(api::TimestampLevel::User).has_value());
	REQUIRE(socket.send_to(api::as_bytes("tock"), local_address(socket), network.local_ia()) == 4U);
	received = socket.receive_timestamped(buffer);
	REQUIRE(received.has_value());
	CHECK(received->timestamp.level == api::TimestampLevel::User);
	CHECK(socket.transmit_timestamp(100ms)->level == api::TimestampLevel::User);
}

TEST_CASE("api: set_hardware_timestamping")
{
	CHECK(api::set_hardware_timestamping("", true).error() == api::Error::AddrNotAvailable);
	CHECK(api::set_hardware_timestamping("no-such-if0", true).error() != api::Error::Generic);
}
