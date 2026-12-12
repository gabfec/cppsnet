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
#pragma once

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <sys/types.h>
#include <vector>

// A mock endhost API (an HTTP/1.1 server) for the tests of the endhost API.

/** The answer of the mock server to one connection. */
struct MockReply {
	/** The path of the request, the server answers 400 to another one. */
	std::string path;
	/** The protobuf message of the request, none for any, else the server answers 400 to another one. */
	std::optional<std::vector<std::uint8_t>> request;
	/** The HTTP response, none to close the connection without an answer. */
	std::optional<std::string> response;
	/** Whether the server keeps the connection open after the response, until the client closes it. */
	bool keep_open = false;
	/** With TLS, whether the client rejects the certificate of the server, so that the handshake fails. */
	bool rejected = false;
	/** With TLS, whether the server closes the connection without close_notify. */
	bool no_close_notify = false;
};

/**
 * The certificate of a mock server over TLS, of the test data: server.pem (localhost and 127.0.0.1) or wrong_name.pem,
 * with server.key.
 */
struct MockTls {
	const char *cert_name;
};

/** A server in a child process that answers one connection with each reply, in order. */
class MockServer
{
  public:
	/** Starts a mock server on a free port of the loopback interface, http://127.0.0.1:<port>/api. */
	explicit MockServer(const std::vector<MockReply> &replies);
	/** Starts a mock server over TLS on a free port of the loopback interface, https://localhost:<port>/api. */
	MockServer(const std::vector<MockReply> &replies, MockTls tls);
	MockServer(const MockServer &) = delete;
	MockServer &operator=(const MockServer &) = delete;
	~MockServer();

	/**
	 * Waits until the mock server has answered all the connections, and fails if it did not answer them all, or if a
	 * request was not the expected one.
	 */
	void stop();

	/** The port on the loopback interface. */
	unsigned int port() const
	{
		return port_;
	}

	/** The URL of the server, http://127.0.0.1:<port>/api or https://localhost:<port>/api. */
	const std::string &url() const
	{
		return url_;
	}

  private:
	void start(const std::vector<MockReply> &replies, const char *cert_name);

	pid_t pid_ = -1;
	unsigned int port_ = 0;
	std::string url_;
};

/** The path of a file of the test data of TLS, see tests/unit/testdata/tls/generate.sh. */
inline std::string mock_tls_file(const char *name)
{
	return std::string(TEST_TLS_DATA_DIR) + "/" + name;
}

/** An HTTP response with the status 200 and a body. */
std::string mock_ok_response(std::span<const std::uint8_t> body);

/**
 * The HTTP response of ListUnderlays with the routers of 1-ff00:0:111 and 1-ff00:0:112, and 0, 1 (1-ff00:0:111) or 2
 * (and 1-ff00:0:112) local ASes.
 */
std::string mock_underlays_response(std::size_t n_local_ases);
