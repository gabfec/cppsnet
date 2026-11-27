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

#include "scion/scion.h"
#include "testing.hpp"
#include "util/addr.h"

TEST_CASE("addr: parse_ipv4")
{
	struct sockaddr_storage addr;
	socklen_t addr_len = sizeof(addr);
	scion_ia ia;

	CHECK(
		scion_addr_parse("1-ff00:0:133,127.0.0.100", 30041, &ia, reinterpret_cast<struct sockaddr *>(&addr), &addr_len)
		== 0);

	scion_ia expected_ia;
	CHECK(scion_ia_parse("1-ff00:0:133", strlen("1-ff00:0:133"), &expected_ia) == 0);
	CHECK(ia == expected_ia);

	const auto *addr_in = reinterpret_cast<const struct sockaddr_in *>(&addr);
	CHECK(addr_in->sin_family == AF_INET);
	CHECK(ntohs(addr_in->sin_port) == 30041);
	CHECK(ntohl(addr_in->sin_addr.s_addr) == 0x7f000064);
	CHECK(addr_len == sizeof(struct sockaddr_in));
}

TEST_CASE("addr: parse_ipv6")
{
	struct sockaddr_storage addr;
	socklen_t addr_len = sizeof(addr);
	scion_ia ia;

	CHECK(scion_addr_parse(
			  "2-ff00:0:222,fd00:f00d:cafe::7f00:55", 1234, &ia, reinterpret_cast<struct sockaddr *>(&addr), &addr_len)
		  == 0);

	const auto *addr_in6 = reinterpret_cast<const struct sockaddr_in6 *>(&addr);
	struct in6_addr expected;
	CHECK(inet_pton(AF_INET6, "fd00:f00d:cafe::7f00:55", &expected) == 1);
	CHECK(addr_in6->sin6_family == AF_INET6);
	CHECK(ntohs(addr_in6->sin6_port) == 1234);
	CHECK(std::memcmp(&addr_in6->sin6_addr, &expected, sizeof(expected)) == 0);
	CHECK(addr_len == sizeof(struct sockaddr_in6));
}

TEST_CASE("addr: parse_invalid")
{
	const char *invalid[] = {
		"",
		"1-ff00:0:133",
		"1-ff00:0:133,",
		",127.0.0.1",
		"1-ff00:0:133,not-an-ip",
		"not-an-ia,127.0.0.1",
		"1-ff00:0:133,127.0.0.256",
	};

	for (const char *str : invalid) {
		INFO(str);
		struct sockaddr_storage addr;
		socklen_t addr_len = sizeof(addr);
		scion_ia ia;
		CHECK(scion_addr_parse(str, 1, &ia, reinterpret_cast<struct sockaddr *>(&addr), &addr_len)
			  == SCION_ERR_ADDR_INVALID);
	}
}

TEST_CASE("addr: parse_address_buffer_too_small")
{
	struct sockaddr_in addr;
	socklen_t addr_len = sizeof(addr);
	scion_ia ia;

	// An IPv6 address does not fit into a sockaddr_in
	CHECK(scion_addr_parse("1-ff00:0:133,fd00::1", 1, &ia, reinterpret_cast<struct sockaddr *>(&addr), &addr_len)
		  == SCION_ERR_ADDR_INVALID);
}

TEST_CASE("addr: from_ip")
{
	struct sockaddr_storage addr;
	socklen_t addr_len;

	CHECK(scion_addr_from_ip(SCION_AF_INET, "10.1.2.3", 80, &addr, &addr_len) == 0);
	const auto *addr_in = reinterpret_cast<const struct sockaddr_in *>(&addr);
	CHECK(addr_in->sin_family == AF_INET);
	CHECK(ntohs(addr_in->sin_port) == 80);
	CHECK(ntohl(addr_in->sin_addr.s_addr) == 0x0a010203);
	CHECK(addr_len == sizeof(struct sockaddr_in));

	CHECK(scion_addr_from_ip(SCION_AF_INET6, "fd00::2", 81, &addr, &addr_len) == 0);
	const auto *addr_in6 = reinterpret_cast<const struct sockaddr_in6 *>(&addr);
	struct in6_addr expected;
	CHECK(inet_pton(AF_INET6, "fd00::2", &expected) == 1);
	CHECK(addr_in6->sin6_family == AF_INET6);
	CHECK(ntohs(addr_in6->sin6_port) == 81);
	CHECK(std::memcmp(&addr_in6->sin6_addr, &expected, sizeof(expected)) == 0);
	CHECK(addr_len == sizeof(struct sockaddr_in6));
}

TEST_CASE("addr: from_ip_wildcard")
{
	struct sockaddr_storage addr;
	socklen_t addr_len;

	CHECK(scion_addr_from_ip(SCION_AF_INET, nullptr, 0, &addr, &addr_len) == 0);
	CHECK(reinterpret_cast<const struct sockaddr_in *>(&addr)->sin_addr.s_addr == htonl(INADDR_ANY));
	CHECK(reinterpret_cast<const struct sockaddr_in *>(&addr)->sin_port == 0);

	CHECK(scion_addr_from_ip(SCION_AF_INET6, nullptr, 30041, &addr, &addr_len) == 0);
	CHECK(IN6_IS_ADDR_UNSPECIFIED(&reinterpret_cast<const struct sockaddr_in6 *>(&addr)->sin6_addr));
	CHECK(ntohs(reinterpret_cast<const struct sockaddr_in6 *>(&addr)->sin6_port) == 30041);
}

TEST_CASE("addr: from_ip_invalid")
{
	struct sockaddr_storage addr;
	socklen_t addr_len;

	// The address does not belong to the family.
	CHECK(scion_addr_from_ip(SCION_AF_INET, "fd00::2", 1, &addr, &addr_len) == SCION_ERR_ADDR_INVALID);
	CHECK(scion_addr_from_ip(SCION_AF_INET6, "10.1.2.3", 1, &addr, &addr_len) == SCION_ERR_ADDR_INVALID);
	CHECK(scion_addr_from_ip(SCION_AF_INET, "garbage", 1, &addr, &addr_len) == SCION_ERR_ADDR_INVALID);
	CHECK(scion_addr_from_ip(static_cast<enum scion_addr_family>(12345), "10.1.2.3", 1, &addr, &addr_len)
		  == SCION_ERR_ADDR_FAMILY_UNKNOWN);
}
