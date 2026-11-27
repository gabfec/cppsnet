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
#include <cstring>
#include <vector>

#include "data_plane/udp.hpp"
#include "testing.hpp"

TEST_CASE("udp: serialize_udp")
{
	scion::Udp udp;
	udp.src_port = 31337;
	udp.dst_port = 31000;

	std::array<std::uint8_t, 8> buf{};
	const auto len = scion::udp_serialize(udp, buf);
	REQUIRE(len.has_value());
	CHECK(*len == scion::kUdpHdrLen);

	const std::array<std::uint8_t, 8> test_buf = {
		0x7a,
		0x69,
		0x79,
		0x18,
		0x00,
		0x08,
		0x00,
		0x00,
	};

	CHECK(buf == test_buf);
}

TEST_CASE("udp: deserialize_udp")
{
	const std::array<std::uint8_t, 8> buf = {
		0x7a, // 31337 = 0x7a69
		0x69,
		0x79, // 31000 = 0x7918
		0x18,
		0x00,
		0x08,
		0x00,
		0x00,
	};

	auto udp = scion::udp_deserialize(buf);
	REQUIRE(udp.has_value());

	CHECK(udp->src_port == 31337);
	CHECK(udp->dst_port == 31000);
	CHECK(udp->data_length == 0);
	CHECK(udp->data == nullptr);
}

TEST_CASE("udp: serialize_udp_with_data")
{
	const std::uint8_t data[] = { 'h', 'e', 'l', 'l', 'o' };
	scion::Udp udp;
	udp.src_port = 31337;
	udp.dst_port = 31000;
	udp.data_length = sizeof(data);
	udp.data = data;

	std::array<std::uint8_t, 13> buf{};
	const auto len = scion::udp_serialize(udp, buf);
	REQUIRE(len.has_value());

	// Only the header is serialized, its length includes the data
	const std::array<std::uint8_t, 13> expected = { 0x7a, 0x69, 0x79, 0x18, 0x00, 0x0d, 0x00, 0x00, 0, 0, 0, 0, 0 };
	CHECK(*len == scion::kUdpHdrLen);
	CHECK(buf == expected);
}

TEST_CASE("udp: serialize_udp_buffer_too_small")
{
	const std::uint8_t data[] = { 'h', 'e', 'l', 'l', 'o' };
	scion::Udp udp;
	udp.src_port = 1;
	udp.dst_port = 2;
	udp.data_length = sizeof(data);
	udp.data = data;

	std::array<std::uint8_t, scion::kUdpHdrLen - 1> buf{};
	const auto len = scion::udp_serialize(udp, buf);
	REQUIRE_FALSE(len.has_value());
	CHECK(len.error() == SCION_ERR_BUF_TOO_SMALL);
}

TEST_CASE("udp: serialize_udp_message_too_large")
{
	// The 8 byte header plus the payload no longer fits the 16 bit length field.
	scion::Udp udp;
	udp.src_port = 1;
	udp.dst_port = 2;
	udp.data_length = UINT16_MAX - 7;

	std::array<std::uint8_t, 8> buf{};
	const auto len = scion::udp_serialize(udp, buf);
	REQUIRE_FALSE(len.has_value());
	CHECK(len.error() == SCION_ERR_MSG_TOO_LARGE);
}

TEST_CASE("udp: deserialize_udp_with_data")
{
	const std::array<std::uint8_t, 13> buf = { 0x7a, 0x69, 0x79, 0x18, 0x00, 0x0d, 0x00, 0x00, 'h', 'e', 'l', 'l', 'o' };

	auto udp = scion::udp_deserialize(buf);
	REQUIRE(udp.has_value());

	CHECK(udp->src_port == 31337);
	CHECK(udp->dst_port == 31000);
	REQUIRE(udp->data_length == 5);
	CHECK(std::memcmp(udp->data, "hello", 5) == 0);
	// The data is in the buffer, it is not copied
	CHECK(udp->data == buf.data() + scion::kUdpHdrLen);
}

TEST_CASE("udp: deserialize_udp_ignores_trailing_bytes")
{
	// The payload length comes from the UDP length field, not from the size of the buffer.
	const std::array<std::uint8_t, 12> buf = { 0x00, 0x01, 0x00, 0x02, 0x00, 0x0a, 0x00, 0x00, 'a', 'b', 'c', 'd' };

	auto udp = scion::udp_deserialize(buf);
	REQUIRE(udp.has_value());

	REQUIRE(udp->data_length == 2);
	CHECK(std::memcmp(udp->data, "ab", 2) == 0);
}

TEST_CASE("udp: deserialize_udp_incomplete_header")
{
	const std::array<std::uint8_t, 7> buf = { 0x7a, 0x69, 0x79, 0x18, 0x00, 0x08, 0x00 };

	auto udp = scion::udp_deserialize(buf);
	REQUIRE_FALSE(udp.has_value());
	CHECK(udp.error() == SCION_ERR_NOT_ENOUGH_DATA);
}

TEST_CASE("udp: deserialize_udp_length_shorter_than_header")
{
	const std::array<std::uint8_t, 8> buf = { 0x7a, 0x69, 0x79, 0x18, 0x00, 0x04, 0x00, 0x00 };

	auto udp = scion::udp_deserialize(buf);
	REQUIRE_FALSE(udp.has_value());
	CHECK(udp.error() == SCION_ERR_PACKET_FIELD_INVALID);
}

// The data can continue in another buffer, so only the header needs to be in this one.
TEST_CASE("udp: deserialize_udp_without_data")
{
	const std::array<std::uint8_t, 8> buf = { 0x7a, 0x69, 0x79, 0x18, 0x00, 0x0d, 0x00, 0x00 };

	auto udp = scion::udp_deserialize(buf);
	REQUIRE(udp.has_value());

	CHECK(udp->data_length == 5);
	CHECK(udp->data == buf.data() + scion::kUdpHdrLen);
}

TEST_CASE("udp: udp_len")
{
	scion::Udp udp;
	CHECK(scion::udp_len(udp) == 8);
	udp.data_length = 5;
	CHECK(scion::udp_len(udp) == 13);
}
