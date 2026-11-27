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
#include <cstring>

#include "data_plane/underlay.hpp"
#include "testing.hpp"

TEST_CASE("underlay: underlay_probe_ipv4_loopback")
{
	scion::Underlay underlay;
	underlay.addr_family = SCION_AF_INET;
	underlay.addrlen = sizeof(sockaddr_in);
	auto *remote = reinterpret_cast<sockaddr_in *>(&underlay.addr);
	remote->sin_family = AF_INET;
	remote->sin_port = htons(30042);
	REQUIRE(inet_pton(AF_INET, "127.0.0.1", &remote->sin_addr) == 1);

	sockaddr_in local;
	socklen_t local_len = sizeof(local);
	CHECK(scion::underlay_probe(underlay, reinterpret_cast<sockaddr *>(&local), &local_len) == 0);

	// Connecting to a loopback address selects a loopback source address.
	CHECK(local.sin_family == AF_INET);
	CHECK(ntohl(local.sin_addr.s_addr) == INADDR_LOOPBACK);
}

TEST_CASE("underlay: underlay_probe_unknown_address_family")
{
	scion::Underlay underlay;
	// Zero is not a SCION address family but a valid value of the enum (out-of-range values are undefined behaviour).
	underlay.addr_family = static_cast<scion_addr_family>(0);

	sockaddr_in local;
	socklen_t local_len = sizeof(local);
	CHECK(scion::underlay_probe(underlay, reinterpret_cast<sockaddr *>(&local), &local_len) == SCION_ERR_GENERIC);
}
