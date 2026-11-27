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

#include <cstring>
#include <string>

#include "common/isd_as.hpp"
#include "error.hpp"
#include "scion/scion.h"
#include "testing.hpp"

using namespace scion;

TEST_CASE("isd_as: ia_from_isd_as")
{
	const Isd isd = 0x2;
	const As as = 0xff0000000222;
	const scion_ia ia = ia_from_isd_as(isd, as);
	CHECK(ia == 0x2ff0000000222);
}

TEST_CASE("isd_as: ia_from_isd_as_too_large_as")
{
	const Isd isd = 0x2;
	const As as = 0x55ff0000000222;
	const scion_ia ia = ia_from_isd_as(isd, as);
	CHECK(ia == 0x2ff0000000222);
}

TEST_CASE("isd_as: get_isd")
{
	const scion_ia ia = 0x2ff0000000222;
	CHECK(ia_get_isd(ia) == 0x2);
}

TEST_CASE("isd_as: get_as")
{
	const scion_ia ia = 0x2ff0000000222;
	CHECK(ia_get_as(ia) == 0xff0000000222);
}

TEST_CASE("isd_as: to_wildcard")
{
	const scion_ia ia = 0x2ff0000000222;
	const scion_ia wc = ia_to_wildcard(ia);
	CHECK(ia_get_as(wc) == 0x0);
	CHECK(ia_get_isd(wc) == 0x2);
}

TEST_CASE("isd_as: is_wildcard")
{
	scion_ia ia = 0x2ff0000000222;
	CHECK_FALSE(ia_is_wildcard(ia));
	CHECK(ia_is_wildcard(ia_to_wildcard(ia)));

	ia = 0x2000000000000;
	CHECK(ia_is_wildcard(ia));

	ia = 0x0ff0000000222;
	CHECK(ia_is_wildcard(ia));

	ia = 0x0;
	CHECK(ia_is_wildcard(ia));
}

TEST_CASE("isd_as: parse_ia")
{
	scion_ia ia;

	char buf[] = "2-ff00:0:222";
	CHECK(scion_ia_parse(buf, strlen(buf), &ia) == 0);
	CHECK(ia == 0x2ff0000000222);

	char buf2[] = "71-88";
	CHECK(scion_ia_parse(buf2, strlen(buf2), &ia) == 0);
	CHECK(ia == 0x47000000000058);

	char buf3[] = "64-196722";
	CHECK(scion_ia_parse(buf3, strlen(buf3), &ia) == 0);
	CHECK(ia == 0x40000000030072);
}

// Tests of the C++ functions

TEST_CASE("isd_as: ia_parse")
{
	auto ia = ia_parse("2-ff00:0:222");
	REQUIRE(ia.has_value());
	CHECK(*ia == 0x2ff0000000222);

	ia = ia_parse("71-88");
	REQUIRE(ia.has_value());
	CHECK(*ia == 0x47000000000058);

	ia = ia_parse("64-196722");
	REQUIRE(ia.has_value());
	CHECK(*ia == 0x40000000030072);

	// The ISD-AS is not zero terminated: only the given length counts
	ia = ia_parse(std::string_view("1-ff00:0:110garbage", 12));
	REQUIRE(ia.has_value());
	CHECK(*ia == 0x1ff0000000110);
}

TEST_CASE("isd_as: ia_parse_invalid")
{
	const char *invalid[] = {
		"",
		"-",
		"1",
		"1-",
		"-1",
		"ff00:0:110",
		"x-1",
		"65536-1",
		"-1-1",
		"1-ff00:0",
		"1-ff00",
		"1-fffff:0:0",
		"1--1",
		"1-ff00:",
	};

	for (const char *str : invalid) {
		INFO(str);
		const auto ia = ia_parse(str);
		REQUIRE_FALSE(ia.has_value());
		CHECK(ia.error() == SCION_ERR_INVALID_ISD_AS_STR);

		scion_ia c_ia = 0;
		CHECK(scion_ia_parse(str, strlen(str), &c_ia) == SCION_ERR_INVALID_ISD_AS_STR);
	}
}

TEST_CASE("isd_as: ia_to_string")
{
	CHECK(ia_to_string(0x2ff0000000222) == "2-ff00:0:222");
	CHECK(ia_to_string(0x47000000000058) == "71-88");
	CHECK(ia_to_string(0x40000000030072) == "64-196722");
	CHECK(ia_to_string(0) == "0-0");
	CHECK(ia_to_string(0xffffffffffffffff) == "65535-ffff:ffff:ffff");
}

TEST_CASE("isd_as: ia_str")
{
	char buf[SCION_IA_STRLEN];
	CHECK(scion_ia_str(0xffffffffffffffff, buf, sizeof(buf)) == 0);
	CHECK(std::string(buf) == "65535-ffff:ffff:ffff");

	CHECK(scion_ia_str(0x2ff0000000222, buf, sizeof(buf)) == 0);
	CHECK(std::string(buf) == "2-ff00:0:222");

	// "2-ff00:0:222" needs 13 bytes with the terminating zero
	char small[13];
	CHECK(scion_ia_str(0x2ff0000000222, small, sizeof(small)) == 0);
	CHECK(std::string(small) == "2-ff00:0:222");
	CHECK(scion_ia_str(0x2ff0000000222, small, sizeof(small) - 1) == SCION_ERR_BUF_TOO_SMALL);
	CHECK(scion_ia_str(0x2ff0000000222, small, 0) == SCION_ERR_BUF_TOO_SMALL);
}

TEST_CASE("isd_as: ia_round_trip")
{
	const scion_ia ias[] = { 0x1ff0000000110, 0x2ff0000000222, 0x1000000000001, 0xffffffffffffffff, 0x10000ffffffff,
		0x1000100000000 };
	for (scion_ia ia : ias) {
		const auto parsed = ia_parse(ia_to_string(ia));
		REQUIRE(parsed.has_value());
		CHECK(*parsed == ia);
	}
}

TEST_CASE("isd_as: strerror")
{
	CHECK(std::string(scion::strerror(SCION_ERR_NO_PATHS)) == "no paths");
	CHECK(std::string(scion_strerror(SCION_ERR_NO_PATHS)) == "no paths");
	CHECK(std::string(scion::strerror(SCION_ERR_CONTROL_SERVICE_ERROR)) == "control service error");
	CHECK(std::string(scion::strerror(1234)) == "unknown error");
	CHECK(std::string(scion_strerror(-1234)) == "unknown error");
	CHECK(std::string(scion::strerror(0)) == "unknown error");
}
