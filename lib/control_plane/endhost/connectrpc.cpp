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

#include "control_plane/endhost/connectrpc.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <netdb.h>
#include <string>
#include <strings.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#include <utility>
// lwIP, the TCP/IP stack of ESP-IDF, has no Unix sockets
#ifndef ESP_PLATFORM
#include <sys/un.h>
#define SCION_CONNECTRPC_HAS_UNIX_SOCKETS
#endif

#include "scion/scion.h"

namespace scion::connectrpc {

namespace {

constexpr std::uint16_t kHttpPort = 80;
constexpr std::size_t kMaxHostLen = 255;
constexpr time_t kTimeoutSeconds = 10;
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

Error send_all(int fd, const char *buf, std::size_t len)
{
	while (len > 0) {
		const ssize_t sent = send(fd, buf, len, kSendFlags);
		if (sent < 0 && errno == EINTR) {
			continue;
		}
		if (sent <= 0) {
			return SCION_ERR_CONTROL_SERVICE_REQUEST_FAIL;
		}
		buf += sent;
		len -= static_cast<std::size_t>(sent);
	}
	return kOk;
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
Result<std::vector<std::uint8_t>> receive_response(int fd)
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

		const ssize_t received = recv(fd, buf.data() + len, buf.size() - len - 1, 0);
		if (received < 0 && errno == EINTR) {
			continue;
		}
		if (received < 0) {
			return fail(SCION_ERR_CONTROL_SERVICE_REQUEST_FAIL);
		}
		len += static_cast<std::size_t>(received);
		buf[len] = '\0';
		ret = parse_response(buf.data(), len, received == 0, body, body_len);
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

// Looks up all the addresses of the host of an http URL
Result<std::vector<Address>> lookup_server(std::string_view authority)
{
	auto result = lookup(authority, true, kHttpPort);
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

Result<Server> server_init(std::string_view url_text)
{
	const std::string_view url = c_string(url_text);
	constexpr std::string_view kHttp = "http://";
	constexpr std::string_view kUnix = "unix:";
	if (starts_with(url, "https://")) {
		return fail(SCION_ERR_NOT_SUPPORTED);
	}

	Server server;
	if (starts_with(url, kUnix)) {
#ifdef SCION_CONNECTRPC_HAS_UNIX_SOCKETS
		const std::string_view path = url.substr(kUnix.size());
		Address &address = server.addrs.emplace_back();
		auto *addr = reinterpret_cast<sockaddr_un *>(&address.addr);
		if (path.empty() || path.size() >= sizeof(addr->sun_path)) {
			return fail(SCION_ERR_ADDR_INVALID);
		}
		addr->sun_family = AF_UNIX;
		std::memcpy(addr->sun_path, path.data(), path.size());
		addr->sun_path[path.size()] = '\0';
		address.addr_len = sizeof(*addr);
		server.host = "localhost";
#else
		return fail(SCION_ERR_NOT_SUPPORTED);
#endif
	} else if (starts_with(url, kHttp)) {
		const std::string_view rest = url.substr(kHttp.size());
		const std::size_t slash = rest.find('/');
		const std::string_view authority = rest.substr(0, slash);
		if (!is_valid_url_part(authority, true)
			|| (slash != std::string_view::npos && !is_valid_url_part(rest.substr(slash), false))) {
			return fail(SCION_ERR_ADDR_INVALID);
		}
		auto addrs = lookup_server(authority);
		if (!addrs) {
			return fail(addrs.error());
		}
		server.addrs = std::move(*addrs);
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

	Error err = send_all(fd.fd, header.data(), header.size());
	if (err == kOk) {
		err = send_all(fd.fd, reinterpret_cast<const char *>(request.data()), request.size());
	}
	if (err != kOk) {
		return fail(err);
	}

	return receive_response(fd.fd);
}

} // namespace scion::connectrpc
