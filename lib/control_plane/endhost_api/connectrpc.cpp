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

#include "control_plane/endhost_api/connectrpc.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <climits>
#include <cstring>
#include <memory>
#include <netdb.h>
#include <new>
#include <string>
#include <strings.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#include <utility>

#include <mbedtls/net_sockets.h>
#include <mbedtls/ssl.h>
#include <mbedtls/x509_crt.h>
#include <psa/crypto.h>
#ifdef ESP_PLATFORM
#include "esp_crt_bundle.h"
#include "sdkconfig.h"
#endif

#include "scion/scion.h"

namespace scion::connectrpc {

// The TLS configuration of an https server, with its trust anchors, which the calls share and do not change
struct Tls {
	mbedtls_ssl_config conf;
	mbedtls_x509_crt ca; // the trust anchors, empty with the certificate bundle of ESP-IDF
};

namespace {

constexpr std::uint16_t kHttpPort = 80;
constexpr std::uint16_t kHttpsPort = 443;
// The largest file of CA certificates, larger than the bundles of the systems
constexpr std::size_t kMaxCaFileSize = 16 * 1024 * 1024;
constexpr std::size_t kMaxHostLen = 255;
constexpr int kTimeoutSeconds = 10;
constexpr std::size_t kInitialResponseSize = 4096;
constexpr std::size_t kMaxResponseSize = 16 * 1024 * 1024;

#ifdef MSG_NOSIGNAL
constexpr int kSendFlags = MSG_NOSIGNAL;
#else
constexpr int kSendFlags = 0;
#endif

// The error of a failed lookup: a name that cannot be looked up now is not invalid, as it might resolve later
Error lookup_error(int error, bool numeric_host)
{
	if (numeric_host) {
		return SCION_ERR_ADDR_INVALID;
	}
	return error == EAI_MEMORY ? SCION_ERR_MEM_ALLOC_FAIL : SCION_ERR_CONTROL_SERVICE_CONNECT_FAIL;
}

// Closes a socket when it goes out of scope
struct SocketCloser {
	int fd;

	~SocketCloser()
	{
		if (fd >= 0) {
			(void)close(fd);
		}
	}
};

// The TLS context of a call to an https server, which ends with close_notify, best effort without waiting for the
// socket
struct SslGuard {
	bool active;
	mutable mbedtls_ssl_context ctx;

	explicit SslGuard(bool tls) : active(tls)
	{
		if (active) {
			mbedtls_ssl_init(&ctx);
		}
	}

	SslGuard(const SslGuard &) = delete;
	SslGuard &operator=(const SslGuard &) = delete;

	~SslGuard()
	{
		if (active) {
			(void)mbedtls_ssl_close_notify(&ctx);
			mbedtls_ssl_free(&ctx);
		}
	}
};

// Frees the result of getaddrinfo()
struct AddrinfoFree {
	void operator()(addrinfo *result) const
	{
		freeaddrinfo(result);
	}
};

// Parses a port of 1 to 5 digits, from 1 to 65535
bool parse_port(std::string_view str, std::uint16_t &port)
{
	if (str.empty() || str.size() > std::strlen("65535")) {
		return false;
	}
	std::uint32_t value = 0;
	for (const char c : str) {
		if (c < '0' || c > '9') {
			return false;
		}
		value = value * 10 + static_cast<std::uint32_t>(c - '0');
	}
	if (value == 0 || value > UINT16_MAX) {
		return false;
	}
	port = static_cast<std::uint16_t>(value);
	return true;
}

using AddrinfoList = std::unique_ptr<addrinfo, AddrinfoFree>;

// Looks up the addresses of "<host>[:<port>]", see parse_address()
Result<AddrinfoList> lookup(std::string_view str, bool allow_names, std::uint16_t default_port)
{
	// The host is either an IPv6 address in brackets, or ends at the colon before the port
	std::string_view host = str;
	std::string_view port;
	bool has_port = false;
	const bool bracketed = !str.empty() && str[0] == '[';
	if (bracketed) {
		const std::size_t end = str.find(']');
		if (end == std::string_view::npos) {
			return fail(SCION_ERR_ADDR_INVALID);
		}
		host = str.substr(1, end - 1);
		const std::string_view rest = str.substr(end + 1);
		if (!rest.empty()) {
			if (rest[0] != ':') {
				return fail(SCION_ERR_ADDR_INVALID);
			}
			port = rest.substr(1);
			has_port = true;
		}
	} else {
		// An IPv6 address without brackets has several colons, and is not valid, as its port is ambiguous
		const std::size_t colon = str.find(':');
		if (colon != std::string_view::npos) {
			host = str.substr(0, colon);
			port = str.substr(colon + 1);
			has_port = true;
		}
	}

	std::uint16_t port_value = default_port;
	if (!has_port ? !allow_names : !parse_port(port, port_value)) {
		return fail(SCION_ERR_ADDR_INVALID);
	}
	if (host.empty() || host.size() > kMaxHostLen) {
		return fail(SCION_ERR_ADDR_INVALID);
	}
	const std::string host_str(host);
	char port_str[sizeof("65535")];
	(void)std::snprintf(port_str, sizeof(port_str), "%u", static_cast<unsigned int>(port_value));

	// A host in brackets is an IPv6 address, and a host that is not a name is an IPv4 address
	const bool numeric_host = bracketed || !allow_names;
	addrinfo hints{};
	hints.ai_family = bracketed ? AF_INET6 : (allow_names ? AF_UNSPEC : AF_INET);
	hints.ai_socktype = SOCK_STREAM;
	hints.ai_flags = AI_NUMERICSERV | (numeric_host ? AI_NUMERICHOST : 0);
	addrinfo *result = nullptr;
	const int error = getaddrinfo(host_str.c_str(), port_str, &hints, &result);
	if (error != 0) {
		return fail(lookup_error(error, numeric_host));
	}
	return AddrinfoList(result);
}

// Whether a part of an http URL fits a request: no space, control character, query, fragment or user information
bool is_valid_url_part(std::string_view str, bool authority)
{
	for (const char ch : str) {
		const auto c = static_cast<unsigned char>(ch);
		if (c <= ' ' || c == 0x7f || c == '?' || c == '#' || (authority && c == '@')) {
			return false;
		}
	}
	return true;
}

// A URL is a C string in csnet: it ends at the first 0 byte
std::string_view c_string(std::string_view str)
{
	return str.substr(0, str.find('\0'));
}

bool starts_with(std::string_view str, std::string_view prefix)
{
	return str.substr(0, prefix.size()) == prefix;
}

// A connection to a server, over TLS if it has a TLS context
struct Connection {
	int fd;
	mbedtls_ssl_context *ssl;
};

// Sends bytes of TLS over the socket, for mbedTLS. The socket has a timeout, after which the call fails.
int tls_send(void *ctx, const unsigned char *buf, std::size_t len)
{
	const ssize_t sent = send(*static_cast<const int *>(ctx), buf, len < INT_MAX ? len : INT_MAX, kSendFlags);
	if (sent >= 0) {
		return static_cast<int>(sent);
	}
	return errno == EINTR ? MBEDTLS_ERR_SSL_WANT_WRITE : MBEDTLS_ERR_NET_SEND_FAILED;
}

// Receives bytes of TLS from the socket, for mbedTLS, which takes 0 as the end of the connection
int tls_recv(void *ctx, unsigned char *buf, std::size_t len)
{
	const ssize_t received = recv(*static_cast<const int *>(ctx), buf, len < INT_MAX ? len : INT_MAX, 0);
	if (received >= 0) {
		return static_cast<int>(received);
	}
	return errno == EINTR ? MBEDTLS_ERR_SSL_WANT_READ : MBEDTLS_ERR_NET_RECV_FAILED;
}

// Whether mbedTLS is to be called again, after an interrupted send or receive
bool tls_again(int ret)
{
	return ret == MBEDTLS_ERR_SSL_WANT_READ || ret == MBEDTLS_ERR_SSL_WANT_WRITE;
}

// Makes the TLS handshake with an https server, which verifies its certificate. The context is initialized, and the
// caller frees it with mbedtls_ssl_free(), also on failure.
Error tls_handshake(Connection &c, const Server &server, mbedtls_ssl_context &ssl)
{
	int ret = mbedtls_ssl_setup(&ssl, &server.tls->conf);
	if (ret == 0) {
		// The name that the certificate has to have, which is also the server name of SNI
		ret = mbedtls_ssl_set_hostname(&ssl, server.tls_name.c_str());
	}
	if (ret != 0) {
		return ret == MBEDTLS_ERR_SSL_ALLOC_FAILED ? SCION_ERR_MEM_ALLOC_FAIL : SCION_ERR_TLS_SETUP_FAIL;
	}
	mbedtls_ssl_set_bio(&ssl, &c.fd, tls_send, tls_recv, nullptr);
	c.ssl = &ssl;
	while ((ret = mbedtls_ssl_handshake(&ssl)) != 0) {
		if (!tls_again(ret)) {
			return ret == MBEDTLS_ERR_SSL_ALLOC_FAILED ? SCION_ERR_MEM_ALLOC_FAIL : SCION_ERR_CONTROL_SERVICE_CONNECT_FAIL;
		}
	}
	return kOk;
}

Error send_all(const Connection &c, const char *buf, std::size_t len)
{
	while (len > 0) {
		ssize_t sent;
		if (c.ssl != nullptr) {
			// After WANT_READ or WANT_WRITE, mbedTLS is called again with the same data
			const int ret = mbedtls_ssl_write(c.ssl, reinterpret_cast<const unsigned char *>(buf), len);
			if (tls_again(ret)) {
				continue;
			}
			sent = ret;
		} else {
			sent = send(c.fd, buf, len, kSendFlags);
			if (sent < 0 && errno == EINTR) {
				continue;
			}
		}
		if (sent <= 0) {
			return SCION_ERR_CONTROL_SERVICE_REQUEST_FAIL;
		}
		buf += sent;
		len -= static_cast<std::size_t>(sent);
	}
	return kOk;
}

// Receives some bytes. Returns their number, 0 once the server has closed the connection, or -1 on failure. A TLS
// connection that the server closes without close_notify is truncated, as an attacker can close it.
ssize_t receive(const Connection &c, char *buf, std::size_t len, bool &truncated)
{
	for (;;) {
		if (c.ssl != nullptr) {
			const int ret = mbedtls_ssl_read(c.ssl, reinterpret_cast<unsigned char *>(buf), len);
			if (ret >= 0) {
				truncated = ret == 0;
				return ret;
			}
			if (ret == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) {
				return 0;
			}
			// A ticket of TLS 1.3 that follows the handshake
			if (ret == MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET || tls_again(ret)) {
				continue;
			}
			return -1;
		}
		const ssize_t received = recv(c.fd, buf, len, 0);
		if (received < 0 && errno == EINTR) {
			continue;
		}
		return received < 0 ? -1 : received;
	}
}

// Finds a string in a buffer
const char *find(const char *buf, std::size_t len, const char *str)
{
	const std::size_t str_len = std::strlen(str);
	for (std::size_t i = 0; i + str_len <= len; i++) {
		if (std::memcmp(buf + i, str, str_len) == 0) {
			return buf + i;
		}
	}
	return nullptr;
}

// Walks the chunks of a body with the chunked transfer coding, see RFC 9112, section 7.1, and decodes them in place if
// decode is set. The body ends with a 0 byte. Returns 0 once the last chunk and the trailer section are complete, 1 if
// more of the body is needed, or an error.
int walk_chunks(char *body, std::size_t len, bool decode, std::size_t &decoded_len)
{
	const char *end = body + len;
	const char *read = body;
	char *write = body;
	for (;;) {
		char *size_end;
		const unsigned long long chunk_size = std::strtoull(read, &size_end, 16);
		const char *line_end = find(size_end, static_cast<std::size_t>(end - size_end), "\r\n");
		if (line_end == nullptr) {
			return 1;
		}
		if (size_end == read) {
			return SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID;
		}
		read = line_end + 2;
		if (chunk_size == 0) {
			// The trailer section ends with an empty line
			const auto trailer_len = static_cast<std::size_t>(end - read);
			if ((trailer_len < 2 || std::memcmp(read, "\r\n", 2) != 0) && find(read, trailer_len, "\r\n\r\n") == nullptr) {
				return 1;
			}
			break;
		}
		if (chunk_size > static_cast<unsigned long long>(end - read)
			|| static_cast<std::size_t>(end - read) - chunk_size < 2) {
			return 1;
		}
		if (std::memcmp(read + chunk_size, "\r\n", 2) != 0) {
			return SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID;
		}
		if (decode) {
			std::memmove(write, read, static_cast<std::size_t>(chunk_size));
		}
		write += chunk_size;
		read += chunk_size + 2;
	}
	decoded_len = static_cast<std::size_t>(write - body);
	return 0;
}

// Finds the body of an HTTP response with the status code 200, see RFC 9112, in what has been received of it. The
// response ends with a 0 byte. Returns 0 once it is complete, which it is at its Content-Length or last chunk, or else
// when the server closes the connection, 1 if more of it is needed, or an error.
int parse_response(char *response, std::size_t len, bool closed, char *&body, std::size_t &body_len)
{
	const char *headers_end = find(response, len, "\r\n\r\n");
	if (headers_end == nullptr) {
		if (!closed) {
			return 1;
		}
		return len == 0 ? SCION_ERR_CONTROL_SERVICE_REQUEST_FAIL : SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID;
	}
	const char *version = "HTTP/1.";
	if (len < std::strlen("HTTP/1.1 200") || std::strncmp(response, version, std::strlen(version)) != 0) {
		return SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID;
	}

	// ConnectRPC answers a failed call with another status code and a JSON body that describes the error
	if (std::strncmp(response + std::strlen("HTTP/1.1 "), "200", 3) != 0) {
		return SCION_ERR_CONTROL_SERVICE_ERROR;
	}

	bool chunked = false;
	bool has_content_length = false;
	unsigned long long content_length = 0;
	const char *line = find(response, len, "\r\n") + 2;
	while (line < headers_end) {
		const char *line_end = find(line, static_cast<std::size_t>(headers_end + 2 - line), "\r\n");
		const auto line_len = static_cast<std::size_t>(line_end - line);
		const char *content_length_name = "content-length:";
		const char *transfer_encoding_name = "transfer-encoding:";
		if (line_len > std::strlen(content_length_name)
			&& strncasecmp(line, content_length_name, std::strlen(content_length_name)) == 0) {
			char *number_end;
			content_length = std::strtoull(line + std::strlen(content_length_name), &number_end, 10);
			has_content_length = true;
			while (number_end < line_end && (*number_end == ' ' || *number_end == '\t')) {
				number_end++;
			}
			if (number_end != line_end) {
				return SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID;
			}
		} else if (line_len > std::strlen(transfer_encoding_name)
				   && strncasecmp(line, transfer_encoding_name, std::strlen(transfer_encoding_name)) == 0) {
			for (const char *c = line + std::strlen(transfer_encoding_name); c + std::strlen("chunked") <= line_end;
				 c++) {
				if (strncasecmp(c, "chunked", std::strlen("chunked")) == 0) {
					chunked = true;
				}
			}
		}
		line = line_end + 2;
	}

	body = const_cast<char *>(headers_end) + 4;
	const std::size_t remaining = len - static_cast<std::size_t>(body - response);
	if (chunked) {
		// The chunks are decoded once they are all there
		const int ret = walk_chunks(body, remaining, false, body_len);
		if (ret == 0) {
			return walk_chunks(body, remaining, true, body_len);
		}
		return ret == 1 && closed ? SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID : ret;
	}
	if (has_content_length) {
		if (content_length > remaining) {
			return closed ? SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID : 1;
		}
		body_len = static_cast<std::size_t>(content_length);
		return 0;
	}
	if (!closed) {
		return 1;
	}
	body_len = remaining;
	return 0;
}

// Receives a response until it is complete, which a server that keeps the connection open does not tell otherwise, and
// returns its body
Result<std::vector<std::uint8_t>> receive_response(const Connection &c)
{
	// The response ends with a 0 byte, which is not received
	std::vector<char> buf(kInitialResponseSize);
	std::size_t len = 0;
	char *body = nullptr;
	std::size_t body_len = 0;

	int ret = 1;
	while (ret == 1) {
		if (len + 1 == buf.size()) {
			if (buf.size() >= kMaxResponseSize) {
				return fail(SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID);
			}
			buf.resize(buf.size() * 2);
		}

		bool truncated = false;
		const ssize_t received = receive(c, buf.data() + len, buf.size() - len - 1, truncated);
		if (received < 0) {
			return fail(SCION_ERR_CONTROL_SERVICE_REQUEST_FAIL);
		}
		len += static_cast<std::size_t>(received);
		buf[len] = '\0';
		// A body that ends with the connection is not complete without close_notify over TLS
		ret = parse_response(buf.data(), len, received == 0 && !truncated, body, body_len);
		if (ret == 1 && truncated) {
			ret = SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID;
		}
	}

	if (ret != 0) {
		return fail(ret);
	}
	const auto *message = reinterpret_cast<const std::uint8_t *>(body);
	return std::vector<std::uint8_t>(message, message + body_len);
}

// Connects to the first address of a server that accepts the connection, and returns the socket, or -1
int connect_to_server(const Server &server)
{
	for (const Address &addr : server.addrs) {
		const int fd = socket(addr.addr.ss_family, SOCK_STREAM, 0);
		if (fd < 0) {
			continue;
		}

		timeval timeout{};
		timeout.tv_sec = kTimeoutSeconds;
		(void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
		(void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
#ifdef SO_NOSIGPIPE
		int one = 1;
		(void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif

		if (connect(fd, reinterpret_cast<const sockaddr *>(&addr.addr), addr.addr_len) == 0) {
			return fd;
		}
		(void)close(fd);
	}
	return -1;
}

// Looks up all the addresses of the host of an http or https URL
Result<std::vector<Address>> lookup_server(std::string_view authority, std::uint16_t default_port)
{
	auto result = lookup(authority, true, default_port);
	if (!result) {
		return fail(result.error());
	}

	std::vector<Address> addrs;
	for (const addrinfo *ai = result->get(); ai != nullptr; ai = ai->ai_next) {
		Address addr;
		std::memcpy(&addr.addr, ai->ai_addr, ai->ai_addrlen);
		addr.addr_len = ai->ai_addrlen;
		addrs.push_back(addr);
	}
	return addrs;
}

void tls_free(Tls *tls)
{
	if (tls == nullptr) {
		return;
	}
	mbedtls_ssl_config_free(&tls->conf);
	mbedtls_x509_crt_free(&tls->ca);
	delete tls;
}

// Adds the CA certificates of a PEM file to the trust anchors. A bundle of a system may have certificates that mbedTLS
// cannot parse, which are left out, but at least one has to be valid.
Error load_ca_file(mbedtls_x509_crt &ca, const char *path)
{
	std::FILE *file = std::fopen(path, "rb");
	if (file == nullptr) {
		return SCION_ERR_FILE_NOT_FOUND;
	}
	std::vector<unsigned char> buf(65536);
	std::size_t len = 0;
	int ret = 0;
	while (ret == 0) {
		// mbedtls_x509_crt_parse() wants PEM data with its terminating NUL
		if (len == buf.size() - 1) {
			if (buf.size() >= kMaxCaFileSize) {
				ret = SCION_ERR_TLS_SETUP_FAIL;
				break;
			}
			buf.resize(buf.size() * 2);
		}
		const std::size_t read = std::fread(buf.data() + len, 1, buf.size() - 1 - len, file);
		len += read;
		if (read == 0) {
			ret = std::ferror(file) != 0 ? SCION_ERR_FILE_NOT_FOUND : 1;
		}
	}
	(void)std::fclose(file);
	if (ret != 1) {
		return ret;
	}
	buf[len] = '\0';
	return mbedtls_x509_crt_parse(&ca, buf.data(), len + 1) < 0 || ca.raw.p == nullptr ? SCION_ERR_TLS_SETUP_FAIL : kOk;
}

#ifndef ESP_PLATFORM
// The bundles of CA certificates of the systems, see the root_*.go files of the crypto/x509 package of Go
constexpr const char *kSystemCaFiles[] = {
	"/etc/ssl/certs/ca-certificates.crt", // Debian, Ubuntu, Gentoo, Arch
	"/etc/pki/tls/certs/ca-bundle.crt", // Fedora, RHEL 6
	"/etc/ssl/ca-bundle.pem", // openSUSE
	"/etc/pki/tls/cacert.pem", // OpenELEC
	"/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", // CentOS, RHEL 7
	"/etc/ssl/cert.pem", // Alpine, macOS, FreeBSD, OpenBSD
	"/usr/local/etc/ssl/cert.pem", // FreeBSD
	"/usr/local/share/certs/ca-root-nss.crt", // FreeBSD
};
#endif

// Sets the trust anchors to the CA certificates of the system: the file of SSL_CERT_FILE if it is set, or else the
// first bundle of the system that exists, or the certificate bundle of ESP-IDF
Error use_system_cas(Tls &tls)
{
#ifdef ESP_PLATFORM
#ifdef CONFIG_MBEDTLS_CERTIFICATE_BUNDLE
	return esp_crt_bundle_attach(&tls.conf) == ESP_OK ? kOk : SCION_ERR_TLS_SETUP_FAIL;
#else
	(void)tls;
	return SCION_ERR_NOT_SUPPORTED;
#endif
#else
	const char *env = std::getenv("SSL_CERT_FILE");
	Error ret = SCION_ERR_FILE_NOT_FOUND;
	if (env != nullptr && *env != '\0') {
		ret = load_ca_file(tls.ca, env);
	} else {
		for (const char *path : kSystemCaFiles) {
			ret = load_ca_file(tls.ca, path);
			if (ret != SCION_ERR_FILE_NOT_FOUND) {
				break;
			}
		}
	}
	if (ret == kOk) {
		mbedtls_ssl_conf_ca_chain(&tls.conf, &tls.ca, nullptr);
	}
	return ret;
#endif
}

// Sets up the TLS configuration of an https server, which verifies the certificate of the server with the CA
// certificates of a file, or else of the system
Result<std::unique_ptr<Tls, TlsDeleter>> tls_new(const char *ca_file)
{
	if (psa_crypto_init() != PSA_SUCCESS) {
		return fail(SCION_ERR_TLS_SETUP_FAIL);
	}
	std::unique_ptr<Tls, TlsDeleter> tls(new (std::nothrow) Tls, TlsDeleter{ tls_free });
	if (tls == nullptr) {
		return fail(SCION_ERR_MEM_ALLOC_FAIL);
	}
	mbedtls_ssl_config_init(&tls->conf);
	mbedtls_x509_crt_init(&tls->ca);

	Error ret = kOk;
	if (mbedtls_ssl_config_defaults(
			&tls->conf, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT)
		!= 0) {
		ret = SCION_ERR_TLS_SETUP_FAIL;
	} else if (ca_file != nullptr) {
		ret = load_ca_file(tls->ca, ca_file);
		if (ret == kOk) {
			mbedtls_ssl_conf_ca_chain(&tls->conf, &tls->ca, nullptr);
		}
	} else {
		ret = use_system_cas(*tls);
	}
	if (ret != kOk) {
		return fail(ret);
	}
	// The server has to have a valid certificate for its name, with TLS 1.2 or 1.3
	mbedtls_ssl_conf_authmode(&tls->conf, MBEDTLS_SSL_VERIFY_REQUIRED);
	mbedtls_ssl_conf_min_tls_version(&tls->conf, MBEDTLS_SSL_VERSION_TLS1_2);
	return tls;
}

// Sets up the TLS of an https server, whose certificate is verified for the host of the URL, an IP address without its
// brackets or a name
Error init_tls(Server &server, std::string_view authority, const char *ca_file)
{
	std::string_view host;
	if (authority[0] == '[') {
		host = authority.substr(1, authority.find(']') - 1);
	} else {
		host = authority.substr(0, authority.find(':'));
	}
	server.tls_name = std::string(host);
	auto tls = tls_new(ca_file);
	if (!tls) {
		return tls.error();
	}
	server.tls = std::move(*tls);
	return kOk;
}

} // namespace

Result<Address> parse_address(std::string_view str, bool allow_names, std::uint16_t default_port)
{
	auto result = lookup(str, allow_names, default_port);
	if (!result) {
		return fail(result.error());
	}
	const addrinfo *first = result->get();
	Address address;
	std::memcpy(&address.addr, first->ai_addr, first->ai_addrlen);
	address.addr_len = first->ai_addrlen;
	return address;
}

Result<Server> server_init(std::string_view url_text, const char *ca_file)
{
	const std::string_view url = c_string(url_text);
	constexpr std::string_view kHttp = "http://";
	constexpr std::string_view kHttps = "https://";
	const bool is_https = starts_with(url, kHttps);

	Server server;
	if (is_https || starts_with(url, kHttp)) {
		const std::string_view rest = url.substr(is_https ? kHttps.size() : kHttp.size());
		const std::size_t slash = rest.find('/');
		const std::string_view authority = rest.substr(0, slash);
		if (!is_valid_url_part(authority, true)
			|| (slash != std::string_view::npos && !is_valid_url_part(rest.substr(slash), false))) {
			return fail(SCION_ERR_ADDR_INVALID);
		}
		auto addrs = lookup_server(authority, is_https ? kHttpsPort : kHttpPort);
		if (!addrs) {
			return fail(addrs.error());
		}
		server.addrs = std::move(*addrs);
		if (is_https) {
			const Error err = init_tls(server, authority, ca_file);
			if (err != kOk) {
				return fail(err);
			}
		}
		server.host = std::string(authority);

		// The prefix of the paths, without a trailing slash
		std::string_view prefix = slash == std::string_view::npos ? std::string_view() : rest.substr(slash);
		while (!prefix.empty() && prefix.back() == '/') {
			prefix.remove_suffix(1);
		}
		server.path_prefix = std::string(prefix);
	} else {
		return fail(SCION_ERR_ADDR_INVALID);
	}

	return server;
}

Result<std::vector<std::uint8_t>> call(
	const Server &server, std::string_view procedure, std::span<const std::uint8_t> request)
{
	// The header of a request: the prefix and the procedure, the host, and the length of the message
	char content_length[32];
	(void)std::snprintf(content_length, sizeof(content_length), "%zu", request.size());
	std::string header;
	header.append("POST ").append(server.path_prefix).append(procedure).append(" HTTP/1.1\r\n");
	header.append("Host: ").append(server.host).append("\r\n");
	header.append("Content-Type: application/proto\r\n");
	header.append("Content-Length: ").append(content_length).append("\r\n");
	header.append("Connect-Protocol-Version: 1\r\n");
	header.append("Connection: close\r\n");
	header.append("\r\n");

	const SocketCloser fd{ connect_to_server(server) };
	if (fd.fd < 0) {
		return fail(SCION_ERR_CONTROL_SERVICE_CONNECT_FAIL);
	}
	Connection c{ .fd = fd.fd, .ssl = nullptr };
	// The TLS context ends before the socket is closed
	const SslGuard ssl{ server.tls != nullptr };
	if (server.tls != nullptr) {
		const Error err = tls_handshake(c, server, ssl.ctx);
		if (err != kOk) {
			return fail(err);
		}
	}

	Error err = send_all(c, header.data(), header.size());
	if (err == kOk) {
		err = send_all(c, reinterpret_cast<const char *>(request.data()), request.size());
	}
	if (err != kOk) {
		return fail(err);
	}

	return receive_response(c);
}

} // namespace scion::connectrpc
