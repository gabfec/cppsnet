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

// Common includes and helpers of the unit tests. Each test file includes this header. The tests use doctest (TEST_CASE,
// SUBCASE, CHECK, REQUIRE, CHECK_EQ, ...). The tests are built without exceptions, so no CHECK_THROWS.
//
// Checking results of the library:
//   auto r = scion::ia_parse("1-ff00:0:110");
//   REQUIRE(r.has_value());            // a Result<T> is a std::expected<T, int>
//   CHECK(*r == expected);
//   CHECK(r.error() == SCION_ERR_INVALID_ISD_AS_STR);   // the error is a SCION_ERR_* value
//   CHECK(scion::path_serialize(...) == scion::kOk);     // a function that returns scion::Error

#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>

#include <doctest/doctest.h>

#include "common/isd_as.hpp"
#include "error.hpp"
#include "scion/scion.h"

/** The error of a result, or 0 if it has a value (so that a test can check the error of any result). */
template <class T> int result_code(const scion::Result<T> &result)
{
	return result.has_value() ? 0 : result.error();
}

/** Parses an ISD-AS string, fails the test if it is invalid. */
inline scion_ia parse_ia(const char *str)
{
	auto ia = scion::ia_parse(str);
	REQUIRE(ia.has_value());
	return *ia;
}

/** The path of a topology file in the test data directory, for example test_topology_path("minimal.json"). */
#ifdef TEST_TOPOLOGY_DATA_DIR
inline std::string test_topology_path(const char *name)
{
	return std::string(TEST_TOPOLOGY_DATA_DIR) + "/" + name;
}
#endif

/** Reads a file of a test data directory, fails the test if it cannot be read. */
inline std::vector<std::uint8_t> read_test_file(const std::string &path)
{
	std::FILE *file = std::fopen(path.c_str(), "rb");
	REQUIRE(file != nullptr);
	std::vector<std::uint8_t> data;
	std::uint8_t buf[4096];
	std::size_t len;
	while ((len = std::fread(buf, 1, sizeof(buf), file)) > 0) {
		data.insert(data.end(), buf, buf + len);
	}
	(void)std::fclose(file);
	return data;
}

/** A file of the PKI test data, for example pki_fixture("ISD1-B1-S1.trc"). */
#ifdef TEST_PKI_DATA_DIR
inline std::vector<std::uint8_t> pki_fixture(const char *name)
{
	return read_test_file(std::string(TEST_PKI_DATA_DIR) + "/" + name);
}
#endif
