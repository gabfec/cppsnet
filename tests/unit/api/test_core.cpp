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

// Tests of the C++ API (scion/scion.hpp): errors, addresses, topology and network.

#include "control_plane/endhost_api/mock_server.hpp"
#include "testing.hpp"

#include <arpa/inet.h>
#include <cstring>
#include <netinet/in.h>
#include <string>
#include <utility>

#include <scion/scion.hpp>

namespace api = scion::api;

TEST_CASE("api: error_message")
{
	CHECK(std::string(api::error_message(api::Error::WouldBlock)) == scion_strerror(SCION_ERR_WOULD_BLOCK));
	CHECK(std::string(api::error_message(api::Error::TopologyInvalid)) == scion_strerror(SCION_ERR_TOPOLOGY_INVALID));
	CHECK(std::string(api::error_message(static_cast<api::Error>(-1000))) == "unknown error");
	CHECK(static_cast<int>(api::Error::NoPaths) == SCION_ERR_NO_PATHS);
	CHECK(static_cast<int>(api::Error::CertChainUnverified) == SCION_ERR_CERT_CHAIN_UNVERIFIED);
}

TEST_CASE("api: as_bytes")
{
	const auto bytes = api::as_bytes("abc");
	REQUIRE(bytes.size() == 3);
	CHECK(bytes[0] == std::byte{ 'a' });
	CHECK(bytes[2] == std::byte{ 'c' });
	CHECK(api::as_bytes("").empty());
}

TEST_CASE("api: ia")
{
	auto ia = api::Ia::parse("1-ff00:0:110");
	REQUIRE(ia.has_value());
	CHECK(ia->value() == 0x1ff0000000110);
	CHECK(ia->isd() == 1);
	CHECK(ia->as_number() == 0xff0000000110);
	CHECK(ia->to_string() == "1-ff00:0:110");
	CHECK(*ia == api::Ia(0x1ff0000000110));
	CHECK(*ia == api::Ia::from_isd_as(1, 0xff0000000110));
	CHECK(api::Ia(0x2ff0000000222).to_string() == "2-ff00:0:222");
	CHECK(api::Ia::parse("1-64496")->as_number() == 64496);
	CHECK(api::Ia() < *ia);
	CHECK(api::Ia().to_string() == "0-0");

	auto invalid = api::Ia::parse("1-ff00:0");
	REQUIRE_FALSE(invalid.has_value());
	CHECK(invalid.error() == api::Error::InvalidIsdAsStr);
	CHECK(api::Ia::parse("").error() == api::Error::InvalidIsdAsStr);
}

TEST_CASE("api: socket_address_parse")
{
	auto v4 = api::SocketAddress::parse("127.0.0.100", 31000);
	REQUIRE(v4.has_value());
	CHECK(v4->family() == api::AddressFamily::Ipv4);
	CHECK(v4->port() == 31000);
	CHECK(v4->to_string() == "127.0.0.100:31000");
	REQUIRE(v4->native_length() == sizeof(sockaddr_in));
	const auto *in = reinterpret_cast<const sockaddr_in *>(v4->native());
	CHECK(in->sin_family == AF_INET);
	CHECK(ntohs(in->sin_port) == 31000);
	CHECK(ntohl(in->sin_addr.s_addr) == 0x7f000064);

	auto v6 = api::SocketAddress::parse("fd00:f00d:cafe::7f00:55", 31000);
	REQUIRE(v6.has_value());
	CHECK(v6->family() == api::AddressFamily::Ipv6);
	CHECK(v6->port() == 31000);
	CHECK(v6->to_string() == "[fd00:f00d:cafe::7f00:55]:31000");
	CHECK(v6->native_length() == sizeof(sockaddr_in6));

	CHECK(api::SocketAddress::parse("127.0.0.256", 1).error() == api::Error::AddrInvalid);
	CHECK(api::SocketAddress::parse("localhost", 1).error() == api::Error::AddrInvalid);
	CHECK(api::SocketAddress::parse(std::string(100, '1'), 1).error() == api::Error::AddrInvalid);

	const api::SocketAddress empty;
	CHECK_FALSE(empty.family().has_value());
	CHECK(empty.port() == 0);
	CHECK(empty.to_string().empty());
	CHECK(empty.native_length() == 0);
}

TEST_CASE("api: socket_address_any_native_and_equality")
{
	const api::SocketAddress any4 = api::SocketAddress::any(api::AddressFamily::Ipv4, 31001);
	CHECK(any4.to_string() == "0.0.0.0:31001");
	CHECK(any4 == *api::SocketAddress::parse("0.0.0.0", 31001));
	CHECK(api::SocketAddress::any(api::AddressFamily::Ipv6).to_string() == "[::]:0");

	sockaddr_in in{};
	in.sin_family = AF_INET;
	in.sin_port = htons(42);
	in.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	auto native = api::SocketAddress::from_native(reinterpret_cast<const sockaddr *>(&in), sizeof(in));
	REQUIRE(native.has_value());
	CHECK(*native == *api::SocketAddress::parse("127.0.0.1", 42));
	CHECK_FALSE(*native == *api::SocketAddress::parse("127.0.0.1", 43));
	CHECK_FALSE(*native == *api::SocketAddress::parse("::1", 42));
	CHECK(api::SocketAddress::from_native(reinterpret_cast<const sockaddr *>(&in), sizeof(in) - 1).error()
		  == api::Error::AddrInvalid);

	sockaddr_storage unknown{};
	unknown.ss_family = AF_UNIX;
	CHECK(api::SocketAddress::from_native(reinterpret_cast<const sockaddr *>(&unknown), sizeof(unknown)).error()
		  == api::Error::AddrFamilyUnknown);
}

TEST_CASE("api: topology_from_file")
{
	auto topology = api::Topology::from_file(test_topology_path("minimal.json"));
	REQUIRE(topology.has_value());
	CHECK(topology->local_ia() == *api::Ia::parse("1-ff00:0:111"));
	CHECK(topology->address_family() == api::AddressFamily::Ipv4);
	CHECK_FALSE(topology->is_core());

	auto core = api::Topology::from_file(test_topology_path("core_as.json"));
	REQUIRE(core.has_value());
	CHECK(core->is_core());

	auto ipv6 = api::Topology::from_file(test_topology_path("ipv6.json"));
	REQUIRE(ipv6.has_value());
	CHECK(ipv6->address_family() == api::AddressFamily::Ipv6);

	CHECK(api::Topology::from_file(test_topology_path("does_not_exist.json")).error() == api::Error::FileNotFound);
	CHECK(api::Topology::from_file(test_topology_path("missing_isd_as.json")).error() == api::Error::TopologyInvalid);
}

TEST_CASE("api: topology_from_endhost_api")
{
	MockServer mock({ { .path = "/api/scion.endhost.v1.UnderlayService/ListUnderlays",
		.response = mock_underlays_response(2) } });
	auto topology = api::Topology::from_endhost_api(mock.url(), *api::Ia::parse("1-ff00:0:112"));
	mock.stop();
	REQUIRE(topology.has_value());
	CHECK(topology->local_ia() == *api::Ia::parse("1-ff00:0:112"));
	CHECK(topology->address_family() == api::AddressFamily::Ipv6);
	CHECK_FALSE(topology->is_core());

	CHECK(api::Topology::from_endhost_api("https://10.0.0.1/a?b").error() == api::Error::AddrInvalid);
	CHECK(api::Topology::from_endhost_api("https://10.0.0.1", api::Ia(), "/nonexistent/ca.pem").error()
		  == api::Error::FileNotFound);
	CHECK(api::Topology::from_endhost_api("ftp://10.0.0.1").error() == api::Error::AddrInvalid);
}

TEST_CASE("api: network")
{
	auto topology = api::Topology::from_file(test_topology_path("minimal.json"));
	REQUIRE(topology.has_value());
	auto network = api::Network::create(std::move(*topology));
	REQUIRE(network.has_value());
	CHECK(network->local_ia() == *api::Ia::parse("1-ff00:0:111"));
	CHECK(network->topology().local_ia() == network->local_ia());
	CHECK(network->address_family() == api::AddressFamily::Ipv4);

	// The network can be moved, the topology stays where it is
	api::Network moved = std::move(*network);
	CHECK(moved.local_ia() == *api::Ia::parse("1-ff00:0:111"));

	CHECK(moved.load_trcs(std::string(TEST_TOPOLOGY_DATA_DIR) + "/trcs").has_value());
	CHECK(moved.load_trcs(std::string(TEST_TOPOLOGY_DATA_DIR) + "/does_not_exist").error() == api::Error::FileNotFound);
	CHECK(moved.load_trcs(std::string(TEST_TOPOLOGY_DATA_DIR) + "/trcs_invalid").error() == api::Error::TrcInvalid);
}

TEST_CASE("api: network_fetch_paths_to_the_local_as")
{
	auto topology = api::Topology::from_file(test_topology_path("minimal.json"));
	REQUIRE(topology.has_value());
	auto network = api::Network::create(std::move(*topology));
	REQUIRE(network.has_value());

	// The path to the local AS is the empty path, no control service is needed
	auto paths = network->fetch_paths(network->local_ia());
	REQUIRE(paths.has_value());
	REQUIRE(paths->size() == 1);
	const api::PathView path = (*paths)[0];
	CHECK(path.is_empty());
	CHECK(path.source() == network->local_ia());
	CHECK(path.destination() == network->local_ia());
	CHECK(path.hop_count() == 0);
	CHECK_FALSE(path.has_metadata());
	CHECK(path.mtu() == 0);
	CHECK(path.ases().empty());
	CHECK(path.interfaces().empty());
	CHECK_FALSE(path.is_down());
}
