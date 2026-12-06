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

#include "control_plane/endhost/mock_server.hpp"

#include <arpa/inet.h>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include <mbedtls/net_sockets.h>
#include <mbedtls/pk.h>
#include <mbedtls/ssl.h>
#include <mbedtls/x509_crt.h>
#include <psa/crypto.h>

#include "proto/endhost/v1/underlay.pb-c.h"
#include "testing.hpp"

namespace {

// A connection of the mock server, over TLS if it has a TLS context
struct MockConn {
	mbedtls_net_context net;
	mbedtls_ssl_context *ssl = nullptr;
};

ssize_t conn_recv(MockConn &c, void *buf, std::size_t len)
{
	if (c.ssl == nullptr) {
		return recv(c.net.fd, buf, len, 0);
	}
	int ret;
	do {
		ret = mbedtls_ssl_read(c.ssl, static_cast<unsigned char *>(buf), len);
	} while (ret == MBEDTLS_ERR_SSL_WANT_READ || ret == MBEDTLS_ERR_SSL_WANT_WRITE);
	return ret;
}

ssize_t conn_send(MockConn &c, const void *buf, std::size_t len)
{
	if (c.ssl == nullptr) {
		return write(c.net.fd, buf, len);
	}
	std::size_t sent = 0;
	while (sent < len) {
		const int ret = mbedtls_ssl_write(c.ssl, static_cast<const unsigned char *>(buf) + sent, len - sent);
		if (ret == MBEDTLS_ERR_SSL_WANT_READ || ret == MBEDTLS_ERR_SSL_WANT_WRITE) {
			continue;
		}
		if (ret <= 0) {
			return -1;
		}
		sent += static_cast<std::size_t>(ret);
	}
	return static_cast<ssize_t>(len);
}

// Reads a request, its header and as many bytes of body as the header announces, and returns whether it is the
// request of the reply
bool read_request(MockConn &c, const MockReply &reply)
{
	static char request[65536];
	std::size_t len = 0;
	char *body = nullptr;
	std::size_t body_len = 0;
	while (len < sizeof(request) - 1) {
		const ssize_t received = conn_recv(c, request + len, sizeof(request) - 1 - len);
		if (received <= 0) {
			return false;
		}
		len += static_cast<std::size_t>(received);
		request[len] = '\0';
		if (body == nullptr && (body = std::strstr(request, "\r\n\r\n")) != nullptr) {
			body += 4;
			const char *content_length = std::strstr(request, "Content-Length: ");
			body_len = content_length == nullptr
						   ? 0
						   : std::strtoul(content_length + std::strlen("Content-Length: "), nullptr, 10);
		}
		if (body != nullptr && len - static_cast<std::size_t>(body - request) >= body_len) {
			break;
		}
	}

	const std::string request_line = "POST " + reply.path + " HTTP/1.1\r\n";
	if (body == nullptr || std::strncmp(request, request_line.c_str(), request_line.size()) != 0) {
		return false;
	}
	return !reply.request.has_value()
		   || (body_len == reply.request->size() && std::memcmp(body, reply.request->data(), body_len) == 0);
}

// The TLS configuration of the mock server
struct MockTlsConfig {
	mbedtls_ssl_config conf;
	mbedtls_x509_crt cert;
	mbedtls_pk_context key;
};

void mock_tls_init(MockTlsConfig &tls, const char *cert_name)
{
	if (psa_crypto_init() != PSA_SUCCESS) {
		_exit(2);
	}
	mbedtls_ssl_config_init(&tls.conf);
	mbedtls_x509_crt_init(&tls.cert);
	mbedtls_pk_init(&tls.key);
	if (mbedtls_x509_crt_parse_file(&tls.cert, mock_tls_file(cert_name).c_str()) != 0
		|| mbedtls_pk_parse_keyfile(&tls.key, mock_tls_file("server.key").c_str(), nullptr) != 0
		|| mbedtls_ssl_config_defaults(
			   &tls.conf, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT)
			   != 0
		|| mbedtls_ssl_conf_own_cert(&tls.conf, &tls.cert, &tls.key) != 0) {
		_exit(2);
	}
}

// The child process: answers one connection with each reply, over TLS with a certificate if it has one, and exits with
// 0 if all the requests were expected. It uses no assertions of doctest.
[[noreturn]] void serve(int listen_fd, const std::vector<MockReply> &replies, const char *cert_name)
{
	// A test that does not make all the requests fails instead of waiting forever, and a client that closes the
	// connection does not terminate the server
	alarm(10);
	(void)std::signal(SIGPIPE, SIG_IGN);
	static MockTlsConfig tls;
	if (cert_name != nullptr) {
		mock_tls_init(tls, cert_name);
	}
	const char *bad_request = "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n";
	bool all_expected = true;
	for (const MockReply &reply : replies) {
		MockConn c;
		c.net.fd = accept(listen_fd, nullptr, nullptr);
		if (c.net.fd < 0) {
			_exit(1);
		}
		mbedtls_ssl_context ssl;
		if (cert_name != nullptr) {
			mbedtls_ssl_init(&ssl);
			if (mbedtls_ssl_setup(&ssl, &tls.conf) != 0) {
				_exit(2);
			}
			mbedtls_ssl_set_bio(&ssl, &c.net, mbedtls_net_send, mbedtls_net_recv, nullptr);
			c.ssl = &ssl;
			int ret;
			do {
				ret = mbedtls_ssl_handshake(&ssl);
			} while (ret == MBEDTLS_ERR_SSL_WANT_READ || ret == MBEDTLS_ERR_SSL_WANT_WRITE);
			if (ret != 0 || reply.rejected) {
				// The handshake fails if and only if the client rejects the server
				all_expected = all_expected && ret != 0 && reply.rejected;
				mbedtls_ssl_free(&ssl);
				(void)close(c.net.fd);
				continue;
			}
		}

		if (!read_request(c, reply)) {
			all_expected = false;
			(void)conn_send(c, bad_request, std::strlen(bad_request));
		} else if (reply.response.has_value()) {
			(void)conn_send(c, reply.response->data(), reply.response->size());
		}
		if (reply.keep_open) {
			char buf[256];
			while (conn_recv(c, buf, sizeof(buf)) > 0) {
			}
		}
		if (c.ssl != nullptr) {
			if (!reply.no_close_notify) {
				(void)mbedtls_ssl_close_notify(c.ssl);
			}
			mbedtls_ssl_free(c.ssl);
		}
		(void)close(c.net.fd);
	}
	_exit(all_expected ? 0 : 1);
}

} // namespace

MockServer::MockServer(const std::vector<MockReply> &replies)
{
	start(replies, nullptr);
}

MockServer::MockServer(const std::vector<MockReply> &replies, MockTls tls)
{
	start(replies, tls.cert_name);
}

void MockServer::start(const std::vector<MockReply> &replies, const char *cert_name)
{
	sockaddr_in addr{};
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	const int listen_fd = socket(AF_INET, SOCK_STREAM, 0);
	REQUIRE(listen_fd >= 0);
	REQUIRE(bind(listen_fd, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) == 0);
	socklen_t addr_len = sizeof(addr);
	REQUIRE(getsockname(listen_fd, reinterpret_cast<sockaddr *>(&addr), &addr_len) == 0);
	port_ = ntohs(addr.sin_port);
	url_ = (cert_name != nullptr ? "https://localhost:" : "http://127.0.0.1:") + std::to_string(port_) + "/api";
	REQUIRE(listen(listen_fd, static_cast<int>(replies.size())) == 0);

	pid_ = fork();
	REQUIRE(pid_ >= 0);
	if (pid_ == 0) {
		serve(listen_fd, replies, cert_name);
	}
	(void)close(listen_fd);
}

MockServer::~MockServer()
{
	if (pid_ > 0) {
		stop();
	}
}

void MockServer::stop()
{
	if (pid_ <= 0) {
		return;
	}
	int status;
	const pid_t pid = pid_;
	pid_ = -1;
	REQUIRE(waitpid(pid, &status, 0) == pid);
	CHECK(WIFEXITED(status));
	CHECK(WEXITSTATUS(status) == 0);
}

std::string mock_ok_response(std::span<const std::uint8_t> body)
{
	char header[128];
	const int header_len = std::snprintf(header, sizeof(header),
		"HTTP/1.1 200 OK\r\nContent-Type: application/proto\r\nContent-Length: %zu\r\n\r\n", body.size());
	std::string response(header, static_cast<std::size_t>(header_len));
	response.append(reinterpret_cast<const char *>(body.data()), body.size());
	return response;
}

std::string mock_underlays_response(bool two_local_ases)
{
	const scion_ia ia_111 = parse_ia("1-ff00:0:111");
	const scion_ia ia_112 = parse_ia("1-ff00:0:112");

	std::uint32_t interfaces[] = { 1, 2 };
	char address[] = "192.0.2.1:30042";
	Scion__Endhost__V1__Router router = SCION__ENDHOST__V1__ROUTER__INIT;
	router.isd_as = ia_111;
	router.address = address;
	router.n_interfaces = 2;
	router.interfaces = interfaces;

	std::uint32_t other_interfaces[] = { 3 };
	char other_address[] = "[2001:db8::1]:30042";
	Scion__Endhost__V1__Router other_router = SCION__ENDHOST__V1__ROUTER__INIT;
	other_router.isd_as = ia_112;
	other_router.address = other_address;
	other_router.n_interfaces = 1;
	other_router.interfaces = other_interfaces;

	Scion__Endhost__V1__LocalAs local_as = SCION__ENDHOST__V1__LOCAL_AS__INIT;
	local_as.isd_as = ia_111;
	local_as.mtu = 1472;
	Scion__Endhost__V1__LocalAs other_local_as = SCION__ENDHOST__V1__LOCAL_AS__INIT;
	other_local_as.isd_as = ia_112;
	other_local_as.mtu = 1472;

	Scion__Endhost__V1__Router *routers[] = { &router, &other_router };
	Scion__Endhost__V1__LocalAs *local_ases[] = { &local_as, &other_local_as };
	Scion__Endhost__V1__UdpUnderlay udp = SCION__ENDHOST__V1__UDP_UNDERLAY__INIT;
	udp.n_routers = 2;
	udp.routers = routers;
	udp.n_local_ases = two_local_ases ? 2 : 1;
	udp.local_ases = local_ases;

	Scion__Endhost__V1__ListUnderlaysResponse response = SCION__ENDHOST__V1__LIST_UNDERLAYS_RESPONSE__INIT;
	response.udp = &udp;

	std::uint8_t body[256];
	const std::size_t body_len = scion__endhost__v1__list_underlays_response__pack(&response, body);
	return mock_ok_response({ body, body_len });
}
