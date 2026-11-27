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

#include <array>
#include <cstdint>

#include "common/info_field.hpp"
#include "testing.hpp"

using namespace scion;

TEST_CASE("info_field: serialize_info_field")
{
	InfoField info_field;
	info_field.peer = false;
	info_field.cons_dir = true;
	info_field.seg_id = 0x3bfa;
	info_field.timestamp = 1731596031;

	std::array<std::uint8_t, kInfoLen> buf;
	info_field_serialize(buf, info_field);

	const std::array<std::uint8_t, kInfoLen> test_buf = {
		0x01,
		0x00,
		0x3b,
		0xfa,
		0x67,
		0x36,
		0x0e,
		0xff,
	};

	CHECK(buf == test_buf);
}

TEST_CASE("info_field: deserialize_info_field")
{
	const std::array<std::uint8_t, kInfoLen> buf = {
		0x01,
		0x00,
		0x3b,
		0xfa,
		0x67,
		0x36,
		0x0e,
		0xff,
	};

	const InfoField info_field = info_field_deserialize(buf);

	CHECK_FALSE(info_field.peer);
	CHECK(info_field.cons_dir);
	CHECK(info_field.seg_id == 0x3bfa);
	CHECK(info_field.timestamp == 1731596031);
}

TEST_CASE("info_field: info_field_flags")
{
	const struct {
		bool peer;
		bool cons_dir;
		std::uint8_t flags;
	} cases[] = { { false, false, 0x00 }, { false, true, 0x01 }, { true, false, 0x02 }, { true, true, 0x03 } };

	for (const auto &c : cases) {
		InfoField info_field;
		info_field.peer = c.peer;
		info_field.cons_dir = c.cons_dir;

		std::array<std::uint8_t, kInfoLen> buf;
		info_field_serialize(buf, info_field);
		CHECK(buf[0] == c.flags);

		const InfoField parsed = info_field_deserialize(buf);
		CHECK(parsed.peer == c.peer);
		CHECK(parsed.cons_dir == c.cons_dir);
	}
}

TEST_CASE("info_field: info_field_round_trip_extremes")
{
	InfoField info_field;
	info_field.peer = true;
	info_field.cons_dir = true;
	info_field.seg_id = UINT16_MAX;
	info_field.timestamp = UINT32_MAX;

	std::array<std::uint8_t, kInfoLen> buf;
	info_field_serialize(buf, info_field);

	const InfoField parsed = info_field_deserialize(buf);
	CHECK(parsed.seg_id == UINT16_MAX);
	CHECK(parsed.timestamp == UINT32_MAX);
	CHECK(parsed == info_field);
}

TEST_CASE("info_field: deserialize_info_field_ignores_reserved_bits")
{
	const std::array<std::uint8_t, kInfoLen> buf = { 0xfc, 0xff, 0x00, 0x01, 0x00, 0x00, 0x00, 0x02 };

	const InfoField parsed = info_field_deserialize(buf);
	CHECK_FALSE(parsed.peer);
	CHECK_FALSE(parsed.cons_dir);
	CHECK(parsed.seg_id == 1);
	CHECK(parsed.timestamp == 2);
}
