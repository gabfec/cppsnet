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

#include "util/addr.h"

#include <arpa/inet.h>
#include <cassert>
#include <cstdio>
#include <cstring>
#include <string>
#include <string_view>

#include "common/isd_as.hpp"
#include "scion/scion.h"

extern "C" {

int scion_addr_parse(const char *str, uint16_t port, scion_ia *ia, struct sockaddr *addr, socklen_t *addrlen)
{
	assert(str);
	assert(ia);
	assert(addr);
	assert(addrlen);

	const std::string_view addr_str(str);
	const size_t separator = addr_str.find(',');
	if (separator == std::string_view::npos) {
		return SCION_ERR_ADDR_INVALID;
	}

	auto parsed_ia = scion::ia_parse(addr_str.substr(0, separator));
	if (!parsed_ia) {
		return SCION_ERR_ADDR_INVALID;
	}
	*ia = *parsed_ia;

	const std::string ip_str(addr_str.substr(separator + 1));
	if (ip_str.empty()) {
		return SCION_ERR_ADDR_INVALID;
	}

	if (*addrlen >= sizeof(struct sockaddr_in)
		&& inet_pton(AF_INET, ip_str.c_str(), &(reinterpret_cast<struct sockaddr_in *>(addr))->sin_addr) == 1) {
		auto *addr_in = reinterpret_cast<struct sockaddr_in *>(addr);
		addr_in->sin_family = AF_INET;
		addr_in->sin_port = htons(port);
		*addrlen = sizeof(struct sockaddr_in);
	} else if (*addrlen >= sizeof(struct sockaddr_in6)
			   && inet_pton(AF_INET6, ip_str.c_str(), &(reinterpret_cast<struct sockaddr_in6 *>(addr))->sin6_addr)
					  == 1) {
		auto *addr_in6 = reinterpret_cast<struct sockaddr_in6 *>(addr);
		addr_in6->sin6_family = AF_INET6;
		addr_in6->sin6_port = htons(port);
		*addrlen = sizeof(struct sockaddr_in6);
	} else {
		return SCION_ERR_ADDR_INVALID;
	}

	return 0;
}

int scion_addr_from_ip(
	enum scion_addr_family family, const char *ip, uint16_t port, struct sockaddr_storage *addr, socklen_t *addrlen)
{
	assert(addr);
	assert(addrlen);

	(void)std::memset(addr, 0, sizeof(*addr));

	if (family == SCION_AF_INET) {
		auto *addr_in = reinterpret_cast<struct sockaddr_in *>(addr);
		addr_in->sin_family = AF_INET;
		addr_in->sin_port = htons(port);

		if (ip == nullptr) {
			addr_in->sin_addr.s_addr = htonl(INADDR_ANY);
		} else if (inet_pton(AF_INET, ip, &addr_in->sin_addr) != 1) {
			return SCION_ERR_ADDR_INVALID;
		}

		*addrlen = sizeof(*addr_in);
	} else if (family == SCION_AF_INET6) {
		auto *addr_in6 = reinterpret_cast<struct sockaddr_in6 *>(addr);
		addr_in6->sin6_family = AF_INET6;
		addr_in6->sin6_port = htons(port);

		if (ip == nullptr) {
			addr_in6->sin6_addr = in6addr_any;
		} else if (inet_pton(AF_INET6, ip, &addr_in6->sin6_addr) != 1) {
			return SCION_ERR_ADDR_INVALID;
		}

		*addrlen = sizeof(*addr_in6);
	} else {
		return SCION_ERR_ADDR_FAMILY_UNKNOWN;
	}

	return 0;
}

void scion_addr_print(const struct sockaddr *addr, scion_ia ia)
{
	assert(addr);

	scion_ia_print(ia);
	(void)std::printf(",");

	if (addr->sa_family == AF_INET) {
		const auto *raw_addr = reinterpret_cast<const struct sockaddr_in *>(addr);
		char ip_str[INET_ADDRSTRLEN];
		(void)inet_ntop(AF_INET, &raw_addr->sin_addr, ip_str, sizeof(ip_str));
		(void)std::printf("%s:%d", ip_str, ntohs(raw_addr->sin_port));
	} else if (addr->sa_family == AF_INET6) {
		const auto *raw_addr = reinterpret_cast<const struct sockaddr_in6 *>(addr);
		char ip_str[INET6_ADDRSTRLEN];
		(void)inet_ntop(AF_INET6, &raw_addr->sin6_addr, ip_str, sizeof(ip_str));
		(void)std::printf("%s:%d", ip_str, ntohs(raw_addr->sin6_port));
	} else {
		(void)std::printf("UNKNOWN ADDR TYPE");
	}
}

} // extern "C"
