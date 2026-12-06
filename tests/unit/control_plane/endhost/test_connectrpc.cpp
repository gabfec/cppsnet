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
#include <cstdint>
#include <cstring>
#include <netinet/in.h>
#include <optional>
#include <string>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <vector>

#include "control_plane/endhost/connectrpc.hpp"
#include "control_plane/endhost/mock_server.hpp"
#include "scion/scion.h"
#include "scion/scion_topology.h"
#include "testing.hpp"

namespace connectrpc = scion::connectrpc;

namespace {

constexpr const char kProcedure[] = "/scion.endhost.v1.UnderlayService/ListUnderlays";

const sockaddr_in &as_in(const sockaddr_storage &addr)
{
	return reinterpret_cast<const sockaddr_in &>(addr);
}

const sockaddr_in6 &as_in6(const sockaddr_storage &addr)
{
	return reinterpret_cast<const sockaddr_in6 &>(addr);
}

} // namespace

TEST_CASE("connectrpc: server_init_ipv4_with_prefix")
{
	auto server = connectrpc::server_init("http://10.0.0.1:8080/endhost/");
	REQUIRE(server.has_value());

	REQUIRE(server->addrs.size() == 1);
	const sockaddr_in &addr = as_in(server->addrs[0].addr);
	CHECK(addr.sin_family == AF_INET);
	CHECK(ntohs(addr.sin_port) == 8080);
	CHECK(addr.sin_addr.s_addr == htonl(0x0a000001));
	CHECK(server->host == "10.0.0.1:8080");
	CHECK(server->path_prefix == "/endhost");
}

TEST_CASE("connectrpc: server_init_ipv6_default_port")
{
	auto server = connectrpc::server_init("http://[::1]");
	REQUIRE(server.has_value());

	REQUIRE(server->addrs.size() == 1);
	const sockaddr_in6 &addr = as_in6(server->addrs[0].addr);
	CHECK(addr.sin6_family == AF_INET6);
	CHECK(ntohs(addr.sin6_port) == 80);
	CHECK(server->host == "[::1]");
	CHECK(server->path_prefix == "");
}

TEST_CASE("connectrpc: server_init_unix_socket")
{
	auto server = connectrpc::server_init("unix:/run/scion/endhost.sock");
	REQUIRE(server.has_value());

	REQUIRE(server->addrs.size() == 1);
	const auto &addr = reinterpret_cast<const sockaddr_un &>(server->addrs[0].addr);
	CHECK(addr.sun_family == AF_UNIX);
	CHECK(std::string(addr.sun_path) == "/run/scion/endhost.sock");
}

TEST_CASE("connectrpc: server_init_invalid_urls")
{
	CHECK(result_code(connectrpc::server_init("https://10.0.0.1")) == SCION_ERR_NOT_SUPPORTED);
	CHECK(result_code(connectrpc::server_init("ftp://10.0.0.1")) == SCION_ERR_ADDR_INVALID);
	CHECK(result_code(connectrpc::server_init("http://10.0.0.1:65536")) == SCION_ERR_ADDR_INVALID);
	CHECK(result_code(connectrpc::server_init("http://[::1")) == SCION_ERR_ADDR_INVALID);
	CHECK(result_code(connectrpc::server_init("http://")) == SCION_ERR_ADDR_INVALID);
	CHECK(result_code(connectrpc::server_init("unix:")) == SCION_ERR_ADDR_INVALID);
}

// A URL without a query, a fragment, user information, spaces or control characters, which the request would contain
TEST_CASE("connectrpc: server_init_invalid_characters")
{
	const char *invalid[] = { "http://10.0.0.1/api?x=1", "http://10.0.0.1/api#f", "http://10.0.0.1/a b",
		"http://10.0.0.1/a\tb", "http://10.0.0.1/a\r\nX-Injected: 1", "http://10.0.0.1/a\x7f", "http://10.0.0.1:80?x=1",
		"http://10.0.0.1:80#f", "http://user@10.0.0.1:80", "http://csnet.invalid?x=1", "http://csnet.invalid#f",
		"http://csnet .invalid", "http://csnet.invalid\r\nX-Injected: 1" };
	for (const char *url : invalid) {
		INFO(url);
		CHECK(result_code(connectrpc::server_init(url)) == SCION_ERR_ADDR_INVALID);
	}
}

// A name that cannot be looked up is a valid address of a server that cannot be reached, for now
TEST_CASE("connectrpc: server_init_unknown_name")
{
	// The top-level domain invalid has no names, see RFC 2606
	CHECK(result_code(connectrpc::server_init("http://csnet.invalid:8080"))
		  == SCION_ERR_CONTROL_SERVICE_CONNECT_FAIL);

	scion_topology *topology;
	CHECK(scion_topology_from_endhost_api(&topology, "http://csnet.invalid", 0)
		  == SCION_ERR_CONTROL_SERVICE_CONNECT_FAIL);
}

// The routers of the endhost API have addresses with an IP and a port
TEST_CASE("connectrpc: parse_router_addresses")
{
	auto ipv4 = connectrpc::parse_address("192.0.2.1:30042", false, 0);
	REQUIRE(ipv4.has_value());
	CHECK(ipv4->addr.ss_family == AF_INET);
	CHECK(ntohs(as_in(ipv4->addr).sin_port) == 30042);

	auto ipv6 = connectrpc::parse_address("[2001:db8::1]:31000", false, 0);
	REQUIRE(ipv6.has_value());
	CHECK(ipv6->addr.ss_family == AF_INET6);
	CHECK(ntohs(as_in6(ipv6->addr).sin6_port) == 31000);

	CHECK(result_code(connectrpc::parse_address("router:30042", false, 0)) == SCION_ERR_ADDR_INVALID);
	CHECK(result_code(connectrpc::parse_address("192.0.2.1", false, 0)) == SCION_ERR_ADDR_INVALID);
}

// A port has 1 to 5 digits, and an IPv6 address is in brackets, an IPv4 address not
TEST_CASE("connectrpc: parse_invalid_router_addresses")
{
	const char *invalid[] = { "192.0.2.1:0", "192.0.2.1:-0", "192.0.2.1:+80", "192.0.2.1: 80", "192.0.2.1:80 ",
		"192.0.2.1:65536", "192.0.2.1:000080", "192.0.2.1:", "[192.0.2.1]:80", "::1:80", "2001:db8::1:30042",
		"[2001:db8::1]", "[2001:db8::1]:", "[2001:db8::1]x80", "[2001:db8::1]:0" };
	for (const char *address : invalid) {
		INFO(address);
		CHECK(result_code(connectrpc::parse_address(address, false, 0)) == SCION_ERR_ADDR_INVALID);
	}

	auto max_port = connectrpc::parse_address("192.0.2.1:65535", false, 0);
	REQUIRE(max_port.has_value());
	CHECK(ntohs(as_in(max_port->addr).sin_port) == 65535);
	auto leading_zero = connectrpc::parse_address("192.0.2.1:0080", false, 0);
	REQUIRE(leading_zero.has_value());
	CHECK(ntohs(as_in(leading_zero->addr).sin_port) == 80);

	CHECK(result_code(connectrpc::server_init("http://10.0.0.1:0")) == SCION_ERR_ADDR_INVALID);
	CHECK(result_code(connectrpc::server_init("http://::1")) == SCION_ERR_ADDR_INVALID);
	CHECK(result_code(connectrpc::server_init("http://[10.0.0.1]:80")) == SCION_ERR_ADDR_INVALID);
}

namespace {

// Calls the procedure on a mock server that answers with a response, and keeps the connection open if it should, and
// checks the result
void check_call_keep_open(
	const char *response, bool unix_socket, bool keep_open, int expected, const char *expected_message)
{
	const std::vector<std::uint8_t> request{ 0x08, 0x01 };
	MockReply reply{ .path = std::string("/api") + kProcedure,
		.request = request,
		.response = response == nullptr ? std::nullopt : std::optional<std::string>(response),
		.keep_open = keep_open };
	if (unix_socket) {
		reply.path = kProcedure;
	}
	MockServer mock({ reply }, unix_socket);

	auto server = connectrpc::server_init(mock.url());
	REQUIRE(server.has_value());
	auto message = connectrpc::call(*server, kProcedure, request);
	mock.stop();

	INFO((response == nullptr ? "(none)" : response));
	if (expected == 0) {
		REQUIRE(message.has_value());
		CHECK(std::string(message->begin(), message->end()) == expected_message);
	} else {
		REQUIRE(!message.has_value());
		CHECK(message.error() == expected);
	}
}

void check_call(const char *response, bool unix_socket, int expected, const char *expected_message)
{
	check_call_keep_open(response, unix_socket, false, expected, expected_message);
}

} // namespace

TEST_CASE("connectrpc: call_content_length")
{
	check_call("HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nhello", false, 0, "hello");
}

TEST_CASE("connectrpc: call_chunked")
{
	check_call("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nhel\r\n2;ext=1\r\nlo\r\n0\r\n\r\n", false, 0,
		"hello");
}

TEST_CASE("connectrpc: call_until_closed")
{
	check_call("HTTP/1.1 200 OK\r\nContent-Type: application/proto\r\n\r\nhello", false, 0, "hello");
}

TEST_CASE("connectrpc: call_unix_socket")
{
	check_call("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello", true, 0, "hello");
}

TEST_CASE("connectrpc: call_error_status")
{
	check_call("HTTP/1.1 501 Not Implemented\r\nContent-Type: application/json\r\nContent-Length: 24\r\n\r\n"
			   "{\"code\":\"unimplemented\"}",
		false, SCION_ERR_CONTROL_SERVICE_ERROR, nullptr);
}

TEST_CASE("connectrpc: call_invalid_responses")
{
	check_call("this is not http, it is some plain text of a server", false,
		SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID, nullptr);
	check_call(
		"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhello", false, SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID, nullptr);
	check_call("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n9\r\nhello\r\n0\r\n\r\n", false,
		SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID, nullptr);
}

// A server that keeps the connection open after its response, which ends with its length or its last chunk
TEST_CASE("connectrpc: call_connection_kept_open")
{
	check_call_keep_open("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello", false, true, 0, "hello");
	check_call_keep_open("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", false, true, 0, "");
	check_call_keep_open(
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n", false, true, 0, "hello");
	check_call_keep_open("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nhel\r\n2\r\nlo\r\n0\r\n"
						 "Trailer: 1\r\n\r\n",
		false, true, 0, "hello");
	check_call_keep_open("HTTP/1.1 501 Not Implemented\r\nContent-Length: 24\r\n\r\n{\"code\":\"unimplemented\"}",
		false, true, SCION_ERR_CONTROL_SERVICE_ERROR, nullptr);
}

TEST_CASE("connectrpc: call_closed_without_answer")
{
	check_call(nullptr, false, SCION_ERR_CONTROL_SERVICE_REQUEST_FAIL, nullptr);
}

namespace {

// Returns an address of the loopback interface where nothing listens, as the listening socket is closed
sockaddr_in closed_address()
{
	sockaddr_in addr{};
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	const int fd = socket(AF_INET, SOCK_STREAM, 0);
	REQUIRE(bind(fd, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) == 0);
	socklen_t addr_len = sizeof(addr);
	REQUIRE(getsockname(fd, reinterpret_cast<sockaddr *>(&addr), &addr_len) == 0);
	close(fd);
	return addr;
}

} // namespace

// A host with several addresses, of which the first one does not accept connections
TEST_CASE("connectrpc: call_second_address")
{
	MockServer mock({ { .path = std::string("/api") + kProcedure,
						.response = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello" } },
		false);

	auto server = connectrpc::server_init(mock.url());
	REQUIRE(server.has_value());
	REQUIRE(server->addrs.size() == 1);
	const sockaddr_in closed = closed_address();
	connectrpc::Address first;
	std::memcpy(&first.addr, &closed, sizeof(closed));
	first.addr_len = sizeof(closed);
	server->addrs.insert(server->addrs.begin(), first);

	auto message = connectrpc::call(*server, kProcedure, {});
	mock.stop();

	REQUIRE(message.has_value());
	CHECK(std::string(message->begin(), message->end()) == "hello");
}

TEST_CASE("connectrpc: call_not_reachable")
{
	const sockaddr_in addr = closed_address();
	const std::string url = "http://127.0.0.1:" + std::to_string(ntohs(addr.sin_port));
	auto server = connectrpc::server_init(url);
	REQUIRE(server.has_value());
	auto message = connectrpc::call(*server, kProcedure, {});
	CHECK(result_code(message) == SCION_ERR_CONTROL_SERVICE_CONNECT_FAIL);
}
