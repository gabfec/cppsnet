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

#include "scion/scion.h"

#include <cassert>
#include <cerrno>
#include <cinttypes>
#include <climits>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "common/isd_as.hpp"

static_assert(sizeof("65535-ffff:ffff:ffff") <= SCION_IA_STRLEN, "SCION_IA_STRLEN is not large enough");

namespace scion
{

namespace
{

// Formats the ISD-AS into buf, which must have SCION_IA_STRLEN bytes. Returns the length of the string without the
// terminating zero, or a negative value if snprintf fails.
int format_ia(scion_ia ia, char (&buf)[SCION_IA_STRLEN])
{
	const Isd isd = ia_get_isd(ia);
	const As as = ia_get_as(ia);

	const auto first = static_cast<std::uint16_t>((as >> 32) & 0xffff);
	const auto second = static_cast<std::uint16_t>((as >> 16) & 0xffff);
	const auto third = static_cast<std::uint16_t>(as & 0xffff);

	if (first == 0) {
		// BGP AS numbers are written in decimal
		return std::snprintf(buf, sizeof(buf), "%" PRIu16 "-%" PRIu32, isd, static_cast<std::uint32_t>(as));
	}
	return std::snprintf(buf, sizeof(buf), "%" PRIu16 "-%" PRIx16 ":%" PRIx16 ":%" PRIx16, isd, first, second, third);
}

// Reads a number with strtol like csnet. errno is reset first, as strtol only sets it on errors.
long parse_number(const char *str, char **end, int base, bool *range_error)
{
	errno = 0;
	const long num = std::strtol(str, end, base);
	*range_error = (num == LONG_MIN || num == LONG_MAX) && errno == ERANGE;
	return num;
}

Error parse_isd(const char *buf, Isd *isd)
{
	char *end_ptr = nullptr;
	bool range_error;
	const long num = parse_number(buf, &end_ptr, 10, &range_error);
	if (end_ptr == buf || *end_ptr != '\0' || range_error || num < 0 || num > UINT16_MAX) {
		return SCION_ERR_INVALID_ISD_AS_STR;
	}

	*isd = static_cast<Isd>(num);
	return kOk;
}

// Reads one group of an AS number written in hex groups, csnet does not check what is left of the string.
Error parse_as_group(const char *buf, const char *group, char **end_ptr, std::uint16_t *value)
{
	bool range_error;
	const long num = parse_number(group, end_ptr, 16, &range_error);
	if (*end_ptr == buf || range_error || num < 0 || num > UINT16_MAX) {
		return SCION_ERR_INVALID_ISD_AS_STR;
	}
	*value = static_cast<std::uint16_t>(num);
	return kOk;
}

Error parse_as(const char *buf, size_t len, As *as)
{
	char *end_ptr = nullptr;
	if (std::memchr(buf, ':', len) != nullptr) {
		std::uint16_t group;

		Error err = parse_as_group(buf, buf, &end_ptr, &group);
		if (err != kOk) {
			return err;
		}
		*as = static_cast<As>(group) << 32;

		// csnet reads behind the end of the string if the groups are missing
		if (*end_ptr == '\0') {
			return SCION_ERR_INVALID_ISD_AS_STR;
		}
		err = parse_as_group(buf, end_ptr + 1, &end_ptr, &group);
		if (err != kOk) {
			return err;
		}
		*as |= static_cast<As>(group) << 16;

		if (*end_ptr == '\0') {
			return SCION_ERR_INVALID_ISD_AS_STR;
		}
		err = parse_as_group(buf, end_ptr + 1, &end_ptr, &group);
		if (err != kOk) {
			return err;
		}
		*as |= static_cast<As>(group);
	} else {
		// BGP-AS number, which is in decimal format.
		bool range_error;
		const long num = parse_number(buf, &end_ptr, 10, &range_error);
		if (end_ptr == buf || range_error || num < 0) {
			return SCION_ERR_INVALID_ISD_AS_STR;
		}

		*as = static_cast<As>(num);
	}
	return kOk;
}

} // namespace

Result<scion_ia> ia_parse(std::string_view str)
{
	const size_t dash = str.find('-');
	if (dash == std::string_view::npos || dash == 0 || dash >= str.size()) {
		return fail(SCION_ERR_INVALID_ISD_AS_STR);
	}

	// strtol needs zero terminated strings
	const std::string isd_str(str.substr(0, dash));
	const std::string as_str(str.substr(dash + 1));

	Isd isd;
	Error err = parse_isd(isd_str.c_str(), &isd);
	if (err != kOk) {
		return fail(err);
	}

	As as;
	err = parse_as(as_str.c_str(), as_str.size(), &as);
	if (err != kOk) {
		return fail(err);
	}

	return ia_from_isd_as(isd, as);
}

std::string ia_to_string(scion_ia ia)
{
	char buf[SCION_IA_STRLEN];
	const int len = format_ia(ia, buf);
	if (len < 0) {
		return std::string();
	}
	return std::string(buf, static_cast<size_t>(len));
}

} // namespace scion

extern "C" {

int scion_ia_parse(const char *str, size_t len, scion_ia *ia)
{
	assert(str);
	assert(ia);

	auto result = scion::ia_parse(std::string_view(str, len));
	if (!result) {
		return result.error();
	}
	*ia = *result;
	return 0;
}

int scion_ia_str(scion_ia ia, char *buf, size_t buflen)
{
	char ia_str[SCION_IA_STRLEN];

	const int print_ret = scion::format_ia(ia, ia_str);
	if (print_ret < 0) {
		return SCION_ERR_GENERIC;
	}

	const size_t strlen = static_cast<size_t>(print_ret) + 1;

	assert(strlen <= SCION_IA_STRLEN);

	if (buflen < strlen) {
		return SCION_ERR_BUF_TOO_SMALL;
	}

	(void)std::memcpy(buf, ia_str, strlen);
	return 0;
}

void scion_ia_print(scion_ia ia)
{
	char ia_str[SCION_IA_STRLEN];
	(void)scion_ia_str(ia, ia_str, sizeof(ia_str));
	(void)std::printf("%s", ia_str);
}

} // extern "C"
