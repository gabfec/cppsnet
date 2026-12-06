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
};

/** A server in a child process that answers one connection with each reply, in order. */
class MockServer
{
  public:
	/** Starts a mock server on a free port of the loopback interface, or on a Unix socket. */
	MockServer(const std::vector<MockReply> &replies, bool unix_socket);
	MockServer(const MockServer &) = delete;
	MockServer &operator=(const MockServer &) = delete;
	~MockServer();

	/**
	 * Waits until the mock server has answered all the connections, and fails if it did not answer them all, or if a
	 * request was not the expected one.
	 */
	void stop();

	/** The URL of the server, http://127.0.0.1:<port>/api or unix:<path>. */
	const std::string &url() const
	{
		return url_;
	}

  private:
	pid_t pid_ = -1;
	std::string url_;
	std::string unix_path_;
};

/** An HTTP response with the status 200 and a body. */
std::string mock_ok_response(std::span<const std::uint8_t> body);

/** The HTTP response of ListUnderlays with the routers of 1-ff00:0:111, and of 1-ff00:0:112 if it is a local AS too. */
std::string mock_underlays_response(bool two_local_ases);
