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
#include <netinet/in.h>
#include <optional>
#include <string>
#include <sys/types.h>
#include <vector>

// A mock control service (gRPC over HTTP/2) for the tests of the control service.

/** The answer of the mock control service to one connection, which has one gRPC request. */
struct MockGrpcReply {
	/** The path of the request, the control service answers UNIMPLEMENTED to another one. */
	std::string path;
	/** The protobuf message of the request, none for any, else INVALID_ARGUMENT to another one. */
	std::optional<std::vector<std::uint8_t>> request;
	/** The gRPC status of the answer, 0 for OK. */
	int grpc_status = 0;
	/** The protobuf message of the answer, none for none. */
	std::optional<std::vector<std::uint8_t>> message;
	/** Whether the message is compressed with gzip. */
	bool gzip = false;
};

/** A control service in a child process that answers one connection with each reply, in order, over HTTP/2. */
class MockControlService
{
  public:
	/** Starts a mock control service on a free port of the loopback interface. */
	explicit MockControlService(const std::vector<MockGrpcReply> &replies);
	MockControlService(const MockControlService &) = delete;
	MockControlService &operator=(const MockControlService &) = delete;
	~MockControlService();

	/** Waits until the control service has answered all the connections, and fails if it did not answer them all. */
	void stop();

	const sockaddr_in &address() const
	{
		return addr_;
	}

  private:
	pid_t pid_ = -1;
	sockaddr_in addr_{};
};
