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
#include <cstdlib>
#include <cstring>
#include <netinet/in.h>
#include <optional>
#include <string>
#include <sys/socket.h>
#include <unistd.h>
#include <vector>

#include "control_plane/endhost_api/connectrpc.hpp"
#include "control_plane/endhost_api/mock_server.hpp"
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

TEST_CASE("connectrpc: server_init_invalid_urls")
{
	CHECK(result_code(connectrpc::server_init("ftp://10.0.0.1")) == SCION_ERR_ADDR_INVALID);
	CHECK(result_code(connectrpc::server_init("http://10.0.0.1:65536")) == SCION_ERR_ADDR_INVALID);
	CHECK(result_code(connectrpc::server_init("http://[::1")) == SCION_ERR_ADDR_INVALID);
	CHECK(result_code(connectrpc::server_init("http://")) == SCION_ERR_ADDR_INVALID);
	CHECK(result_code(connectrpc::server_init("unix:/run/scion/endhost.sock")) == SCION_ERR_ADDR_INVALID);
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
void check_call_keep_open(const char *response, bool keep_open, int expected, const char *expected_message)
{
	const std::vector<std::uint8_t> request{ 0x08, 0x01 };
	MockReply reply{ .path = std::string("/api") + kProcedure,
		.request = request,
		.response = response == nullptr ? std::nullopt : std::optional<std::string>(response),
		.keep_open = keep_open };
	MockServer mock({ reply });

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

void check_call(const char *response, int expected, const char *expected_message)
{
	check_call_keep_open(response, false, expected, expected_message);
}

} // namespace

TEST_CASE("connectrpc: call_content_length")
{
	check_call("HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nhello", 0, "hello");
}

TEST_CASE("connectrpc: call_chunked")
{
	check_call(
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nhel\r\n2;ext=1\r\nlo\r\n0\r\n\r\n", 0, "hello");
}

TEST_CASE("connectrpc: call_until_closed")
{
	check_call("HTTP/1.1 200 OK\r\nContent-Type: application/proto\r\n\r\nhello", 0, "hello");
}

TEST_CASE("connectrpc: call_error_status")
{
	check_call("HTTP/1.1 501 Not Implemented\r\nContent-Type: application/json\r\nContent-Length: 24\r\n\r\n"
			   "{\"code\":\"unimplemented\"}",
		SCION_ERR_CONTROL_SERVICE_ERROR, nullptr);
}

TEST_CASE("connectrpc: call_invalid_responses")
{
	check_call(
		"this is not http, it is some plain text of a server", SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID, nullptr);
	check_call(
		"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhello", SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID, nullptr);
	check_call("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n9\r\nhello\r\n0\r\n\r\n",
		SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID, nullptr);
}

// A server that keeps the connection open after its response, which ends with its length or its last chunk
TEST_CASE("connectrpc: call_connection_kept_open")
{
	check_call_keep_open("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello", true, 0, "hello");
	check_call_keep_open("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", true, 0, "");
	check_call_keep_open(
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n", true, 0, "hello");
	check_call_keep_open("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nhel\r\n2\r\nlo\r\n0\r\n"
						 "Trailer: 1\r\n\r\n",
		true, 0, "hello");
	check_call_keep_open("HTTP/1.1 501 Not Implemented\r\nContent-Length: 24\r\n\r\n{\"code\":\"unimplemented\"}", true,
		SCION_ERR_CONTROL_SERVICE_ERROR, nullptr);
}

TEST_CASE("connectrpc: call_closed_without_answer")
{
	check_call(nullptr, SCION_ERR_CONTROL_SERVICE_REQUEST_FAIL, nullptr);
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
		.response = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello" } });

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

// The default port of an https URL is 443, and the certificate of the server is verified for its host, without the
// brackets of an IPv6 address
TEST_CASE("connectrpc: server_init_https")
{
	const std::string ca = mock_tls_file("ca.pem");
	auto server = connectrpc::server_init("https://10.0.0.1/endhost/", ca.c_str());
	REQUIRE(server.has_value());
	REQUIRE(server->addrs.size() == 1);
	CHECK(ntohs(as_in(server->addrs[0].addr).sin_port) == 443);
	CHECK(server->host == "10.0.0.1");
	CHECK(server->path_prefix == "/endhost");
	CHECK(server->tls != nullptr);
	CHECK(server->tls_name == "10.0.0.1");

	server = connectrpc::server_init("https://[::1]:8443", ca.c_str());
	REQUIRE(server.has_value());
	CHECK(ntohs(as_in6(server->addrs[0].addr).sin6_port) == 8443);
	CHECK(server->host == "[::1]:8443");
	CHECK(server->tls_name == "::1");

	server = connectrpc::server_init("https://localhost:8443/api", ca.c_str());
	REQUIRE(server.has_value());
	CHECK(server->tls_name == "localhost");

	// An http URL does not use TLS, nor the file of CA certificates
	server = connectrpc::server_init("http://10.0.0.1", "/nonexistent/ca.pem");
	REQUIRE(server.has_value());
	CHECK(server->tls == nullptr);
	CHECK(server->tls_name.empty());

	CHECK(result_code(connectrpc::server_init("https://10.0.0.1:0")) == SCION_ERR_ADDR_INVALID);
	CHECK(result_code(connectrpc::server_init("https://")) == SCION_ERR_ADDR_INVALID);
	CHECK(result_code(connectrpc::server_init("https://10.0.0.1/a?b")) == SCION_ERR_ADDR_INVALID);
}

namespace {

// Sets SSL_CERT_FILE, or unsets it without a value, while it exists, and restores its previous value
class SslCertFile
{
  public:
	explicit SslCertFile(const char *value)
	{
		const char *previous = std::getenv("SSL_CERT_FILE");
		if (previous != nullptr) {
			previous_ = previous;
		}
		set(value);
	}

	SslCertFile(const SslCertFile &) = delete;
	SslCertFile &operator=(const SslCertFile &) = delete;

	~SslCertFile()
	{
		set(previous_.has_value() ? previous_->c_str() : nullptr);
	}

	void set(const char *value)
	{
		if (value == nullptr) {
			REQUIRE(unsetenv("SSL_CERT_FILE") == 0);
		} else {
			REQUIRE(setenv("SSL_CERT_FILE", value, 1) == 0);
		}
	}

  private:
	std::optional<std::string> previous_;
};

} // namespace

// A file of CA certificates that cannot be read is not found, and one without a certificate is not a valid setup
TEST_CASE("connectrpc: server_init_https_ca_files")
{
	CHECK(result_code(connectrpc::server_init("https://10.0.0.1", "/nonexistent/ca.pem")) == SCION_ERR_FILE_NOT_FOUND);
	CHECK(result_code(connectrpc::server_init("https://10.0.0.1", TEST_TLS_DATA_DIR)) == SCION_ERR_FILE_NOT_FOUND);
	CHECK(result_code(connectrpc::server_init("https://10.0.0.1", mock_tls_file("server.key").c_str()))
		  == SCION_ERR_TLS_SETUP_FAIL);
	CHECK(result_code(connectrpc::server_init("https://10.0.0.1", mock_tls_file("generate.sh").c_str()))
		  == SCION_ERR_TLS_SETUP_FAIL);

	// The CA certificates of the system are those of SSL_CERT_FILE if it is set
	SslCertFile cert_file("/nonexistent/ca.pem");
	CHECK(result_code(connectrpc::server_init("https://10.0.0.1")) == SCION_ERR_FILE_NOT_FOUND);
	cert_file.set(mock_tls_file("ca.pem").c_str());
	CHECK(result_code(connectrpc::server_init("https://10.0.0.1")) == 0);
}

namespace {

// Calls the procedure on a mock server over TLS, which presents a certificate, at a host of the loopback interface,
// with the CA certificates of a file of the test data, or of the system if it is nullptr
scion::Result<std::vector<std::uint8_t>> call_tls(
	const MockReply &reply, const char *cert, const char *host, const char *ca)
{
	MockServer mock({ reply }, MockTls{ cert });
	const std::string url = std::string("https://") + host + ":" + std::to_string(mock.port()) + "/api";
	const std::string ca_path = ca == nullptr ? std::string() : mock_tls_file(ca);

	auto server = connectrpc::server_init(url, ca == nullptr ? nullptr : ca_path.c_str());
	REQUIRE(server.has_value());
	auto message = connectrpc::call(*server, kProcedure, {});
	mock.stop();
	return message;
}

// Calls the procedure over TLS with the test CA, and checks the message of the response
void check_call_tls(const MockReply &reply, const char *host, const char *expected_message)
{
	auto message = call_tls(reply, "server.pem", host, "ca.pem");
	REQUIRE(message.has_value());
	CHECK(std::string(message->begin(), message->end()) == expected_message);
}

MockReply tls_reply(const char *response)
{
	return MockReply{ .path = std::string("/api") + kProcedure, .response = std::string(response) };
}

} // namespace

// The certificate of the server is valid for its name, localhost, and its IP address, 127.0.0.1
TEST_CASE("connectrpc: call_https")
{
	MockReply reply = tls_reply("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
	check_call_tls(reply, "localhost", "hello");
	check_call_tls(reply, "127.0.0.1", "hello");

	reply.response = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nhel\r\n2\r\nlo\r\n0\r\n\r\n";
	check_call_tls(reply, "localhost", "hello");
}

// A server whose certificate a CA of the client did not sign, or is for another name or IP address, is rejected
TEST_CASE("connectrpc: call_https_rejects_server")
{
	MockReply reply = tls_reply("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
	reply.rejected = true;
	CHECK(result_code(call_tls(reply, "server.pem", "localhost", "other_ca.pem"))
		  == SCION_ERR_CONTROL_SERVICE_CONNECT_FAIL);
	CHECK(result_code(call_tls(reply, "wrong_name.pem", "localhost", "ca.pem"))
		  == SCION_ERR_CONTROL_SERVICE_CONNECT_FAIL);
	CHECK(result_code(call_tls(reply, "wrong_name.pem", "127.0.0.1", "ca.pem"))
		  == SCION_ERR_CONTROL_SERVICE_CONNECT_FAIL);
}

// Without a file of CA certificates, those of SSL_CERT_FILE verify the server
TEST_CASE("connectrpc: call_https_system_cas")
{
	MockReply reply = tls_reply("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
	SslCertFile cert_file(mock_tls_file("ca.pem").c_str());
	auto message = call_tls(reply, "server.pem", "localhost", nullptr);
	REQUIRE(message.has_value());
	CHECK(message->size() == 5);

	cert_file.set(mock_tls_file("other_ca.pem").c_str());
	reply.rejected = true;
	CHECK(result_code(call_tls(reply, "server.pem", "localhost", nullptr)) == SCION_ERR_CONTROL_SERVICE_CONNECT_FAIL);
}

// A server that keeps the TLS connection open after its response, which ends with its length or its last chunk
TEST_CASE("connectrpc: call_https_connection_kept_open")
{
	MockReply reply = tls_reply("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
	reply.keep_open = true;
	check_call_tls(reply, "localhost", "hello");

	reply.response = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
	check_call_tls(reply, "localhost", "hello");
}

// A body that ends with the connection is complete over TLS only with close_notify, as an attacker could otherwise
// truncate it, while a body with a length does not need it
TEST_CASE("connectrpc: call_https_close_notify")
{
	MockReply reply = tls_reply("HTTP/1.1 200 OK\r\nContent-Type: application/proto\r\n\r\nhello");
	check_call_tls(reply, "localhost", "hello");

	reply.no_close_notify = true;
	CHECK(result_code(call_tls(reply, "server.pem", "localhost", "ca.pem"))
		  == SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID);

	reply.response = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
	check_call_tls(reply, "localhost", "hello");
}
