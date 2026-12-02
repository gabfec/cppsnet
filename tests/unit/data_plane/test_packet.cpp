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
#include <array>
#include <cstdint>
#include <cstring>
#include <vector>

#include "data_plane/packet.hpp"
#include "data_plane/path.hpp"
#include "data_plane/udp.hpp"
#include "scion/scion.h"
#include "testing.hpp"

using namespace scion;

namespace
{

const std::uint8_t empty_path_packet[] = {
	0x00,
	0x00,
	0x00,
	0x01,
	0x11,
	0x09,
	0x00,
	0x03,
	0x00,
	0x00,
	0x00,
	0x00,
	0x00,
	0x01,
	0xff,
	0x00,
	0x00,
	0x00,
	0x01,
	0x21,
	0x00,
	0x02,
	0xff,
	0x00,
	0x00,
	0x00,
	0x02,
	0x21,
	0x7f,
	0x00,
	0x00,
	0x66,
	0x7f,
	0x00,
	0x00,
	0xbd,
	0x61,
	0x62,
	0x63,
};

constexpr std::size_t EMPTY_PATH_HDR_LEN = 36;

Packet init_empty_path_packet()
{
	Packet packet;
	packet.flow_id = 1;
	packet.next_hdr = SCION_PROTO_UDP;
	packet.path_type = static_cast<std::uint8_t>(PathType::Empty);
	packet.dst_ia = 0x1ff0000000121;
	packet.src_ia = 0x2ff0000000221;

	packet.dst_addr_type = kAddrTypeT4Ip;
	packet.raw_dst_addr_length = 4;
	std::memcpy(packet.raw_dst_addr.data(), &empty_path_packet[28], 4);

	packet.src_addr_type = kAddrTypeT4Ip;
	packet.raw_src_addr_length = 4;
	std::memcpy(packet.raw_src_addr.data(), &empty_path_packet[32], 4);

	packet.payload_len = 3;
	packet.payload = reinterpret_cast<const std::uint8_t *>("abc");
	return packet;
}

void assert_deserialize_fails(std::span<const std::uint8_t> buf, int expected_error)
{
	const auto packet = packet_deserialize(buf);
	REQUIRE_FALSE(packet.has_value());
	CHECK(packet.error() == expected_error);
}

} // namespace

TEST_CASE("packet: serialize_scion_packet")
{
	Packet packet;
	packet.version = 0;
	packet.traffic_class = 0;
	packet.flow_id = 1;
	packet.next_hdr = SCION_PROTO_UDP;
	packet.path_type = static_cast<std::uint8_t>(PathType::Scion);
	packet.dst_ia = 0x1ff0000000121;
	packet.src_ia = 0x2ff0000000221;

	packet.dst_addr_type = kAddrTypeT4Ip;
	struct sockaddr_in dst_sockaddr;
	dst_sockaddr.sin_addr.s_addr = inet_addr("127.0.0.102");
	packet.raw_dst_addr_length = 4;
	std::memcpy(packet.raw_dst_addr.data(), &(dst_sockaddr.sin_addr.s_addr), 4);

	packet.src_addr_type = kAddrTypeT4Ip;
	struct sockaddr_in src_sockaddr;
	src_sockaddr.sin_addr.s_addr = inet_addr("127.0.0.189");
	packet.raw_src_addr_length = 4;
	std::memcpy(packet.raw_src_addr.data(), &(src_sockaddr.sin_addr.s_addr), 4);

	// clang-format off
	const std::uint8_t raw_path_buf[] = {
		0x00, 0x00, 0x20, 0x82, 0x00, 0x00, 0x36, 0x72,
		0x67, 0x37, 0x5e, 0xfc, 0x00, 0x00, 0x6d, 0x1d,
		0x67, 0x37, 0x5e, 0xb3, 0x01, 0x00, 0xf9, 0x5f,
		0x67, 0x37, 0x5e, 0xae, 0x00, 0x3f, 0x00, 0x02,
		0x00, 0x00, 0x87, 0x2d, 0x92, 0x63, 0xd1, 0x97,
		0x00, 0x3f, 0x00, 0x00, 0x01, 0xf4, 0xae, 0xe2,
		0x32, 0xfe, 0xe4, 0xdf, 0x00, 0x3f, 0x01, 0xf6,
		0x00, 0x00, 0x31, 0x76, 0xc2, 0x99, 0x18, 0xf2,
		0x00, 0x3f, 0x00, 0x00, 0x00, 0x03, 0xe1, 0x00,
		0x16, 0xdf, 0xd5, 0x4b, 0x00, 0x3f, 0x00, 0x00,
		0x00, 0x04, 0x25, 0x66, 0x37, 0x02, 0x8d, 0xda,
		0x00, 0x3f, 0x00, 0x03, 0x00, 0x00, 0x2c, 0xad,
		0xf3, 0x51, 0xb8, 0xbd,
	};
	// clang-format on

	packet.path_hdr = raw_path_buf;
	packet.path_hdr_len = sizeof(raw_path_buf);

	const std::uint8_t data[] = { 0x61, 0x62, 0x63 };
	Udp udp_packet;
	udp_packet.data_length = sizeof(data);
	udp_packet.data = data;
	udp_packet.dst_port = 31000;
	udp_packet.src_port = 31000;

	// The payload is the UDP header followed by the data
	std::array<std::uint8_t, kUdpHdrLen + sizeof(data)> payload{};
	const auto udp_hdr_len = udp_serialize(udp_packet, payload);
	REQUIRE(udp_hdr_len.has_value());
	std::memcpy(payload.data() + *udp_hdr_len, data, sizeof(data));
	packet.payload_len = static_cast<std::uint16_t>(udp_len(udp_packet));

	std::array<std::uint8_t, kMaxHdrLen> header_buf{};
	const auto header_length = packet_serialize(packet, header_buf);
	REQUIRE(header_length.has_value());

	// clang-format off
	const std::uint8_t test_buf[] = {
		0x00, 0x00, 0x00, 0x01, 0x11, 0x22, 0x00, 0x0b,
		0x01, 0x00, 0x00, 0x00, 0x00, 0x01, 0xff, 0x00,
		0x00, 0x00, 0x01, 0x21, 0x00, 0x02, 0xff, 0x00,
		0x00, 0x00, 0x02, 0x21, 0x7f, 0x00, 0x00, 0x66,
		0x7f, 0x00, 0x00, 0xbd, 0x00, 0x00, 0x20, 0x82,
		0x00, 0x00, 0x36, 0x72, 0x67, 0x37, 0x5e, 0xfc,
		0x00, 0x00, 0x6d, 0x1d, 0x67, 0x37, 0x5e, 0xb3,
		0x01, 0x00, 0xf9, 0x5f, 0x67, 0x37, 0x5e, 0xae,
		0x00, 0x3f, 0x00, 0x02, 0x00, 0x00, 0x87, 0x2d,
		0x92, 0x63, 0xd1, 0x97, 0x00, 0x3f, 0x00, 0x00,
		0x01, 0xf4, 0xae, 0xe2, 0x32, 0xfe, 0xe4, 0xdf,
		0x00, 0x3f, 0x01, 0xf6, 0x00, 0x00, 0x31, 0x76,
		0xc2, 0x99, 0x18, 0xf2, 0x00, 0x3f, 0x00, 0x00,
		0x00, 0x03, 0xe1, 0x00, 0x16, 0xdf, 0xd5, 0x4b,
		0x00, 0x3f, 0x00, 0x00, 0x00, 0x04, 0x25, 0x66,
		0x37, 0x02, 0x8d, 0xda, 0x00, 0x3f, 0x00, 0x03,
		0x00, 0x00, 0x2c, 0xad, 0xf3, 0x51, 0xb8, 0xbd,
		// TODO - update the last 2 checksum bytes when fixed in scion_udp_serialize
		0x79, 0x18, 0x79, 0x18, 0x00, 0x0b, 0x00, 0x00,
		0x61, 0x62, 0x63,
	};
	// clang-format on

	// The path and the payload are not serialized, they follow the headers
	REQUIRE(*header_length + packet.path_hdr_len + packet.payload_len == sizeof(test_buf));
	CHECK(std::memcmp(header_buf.data(), test_buf, *header_length) == 0);
	CHECK(std::memcmp(raw_path_buf, test_buf + *header_length, packet.path_hdr_len) == 0);
	CHECK(std::memcmp(payload.data(), test_buf + *header_length + packet.path_hdr_len, packet.payload_len) == 0);
}

TEST_CASE("packet: deserialize_scion_packet")
{
	// Path from AS 221 to AS 121 in the test topology

	// clang-format off
	const std::uint8_t buf[] = {
		0x00, 0x00, 0x00, 0x01, 0x11, 0x22, 0x00, 0x0b,
		0x01, 0x00, 0x00, 0x00, 0x00, 0x01, 0xff, 0x00,
		0x00, 0x00, 0x01, 0x21, 0x00, 0x02, 0xff, 0x00,
		0x00, 0x00, 0x02, 0x21, 0x7f, 0x00, 0x00, 0x66,
		0x7f, 0x00, 0x00, 0xbd, 0x85, 0x00, 0x20, 0x82,
		0x00, 0x00, 0x98, 0x90, 0x67, 0x37, 0x5e, 0xfc,
		0x00, 0x00, 0x8c, 0x1d, 0x67, 0x37, 0x5e, 0xb3,
		0x01, 0x00, 0xdc, 0x39, 0x67, 0x37, 0x5e, 0xae,
		0x00, 0x3f, 0x00, 0x02, 0x00, 0x00, 0x87, 0x2d,
		0x92, 0x63, 0xd1, 0x97, 0x00, 0x3f, 0x00, 0x00,
		0x01, 0xf4, 0xae, 0xe2, 0x32, 0xfe, 0xe4, 0xdf,
		0x00, 0x3f, 0x01, 0xf6, 0x00, 0x00, 0x31, 0x76,
		0xc2, 0x99, 0x18, 0xf2, 0x00, 0x3f, 0x00, 0x00,
		0x00, 0x03, 0xe1, 0x00, 0x16, 0xdf, 0xd5, 0x4b,
		0x00, 0x3f, 0x00, 0x00, 0x00, 0x04, 0x25, 0x66,
		0x37, 0x02, 0x8d, 0xda, 0x00, 0x3f, 0x00, 0x03,
		0x00, 0x00, 0x2c, 0xad, 0xf3, 0x51, 0xb8, 0xbd,
		0x79, 0x18, 0x79, 0x18, 0x00, 0x0b, 0x48, 0xda,
		0x61, 0x62, 0x63,
	};

	const std::vector<std::uint8_t> dst_host = { 0x7f, 0x00, 0x00, 0x66 };
	const std::vector<std::uint8_t> src_host = { 0x7f, 0x00, 0x00, 0xbd };

	const std::vector<std::uint8_t> path_buf = {
		0x85, 0x00, 0x20, 0x82, 0x00, 0x00, 0x98, 0x90,
		0x67, 0x37, 0x5e, 0xfc, 0x00, 0x00, 0x8c, 0x1d,
		0x67, 0x37, 0x5e, 0xb3, 0x01, 0x00, 0xdc, 0x39,
		0x67, 0x37, 0x5e, 0xae, 0x00, 0x3f, 0x00, 0x02,
		0x00, 0x00, 0x87, 0x2d, 0x92, 0x63, 0xd1, 0x97,
		0x00, 0x3f, 0x00, 0x00, 0x01, 0xf4, 0xae, 0xe2,
		0x32, 0xfe, 0xe4, 0xdf, 0x00, 0x3f, 0x01, 0xf6,
		0x00, 0x00, 0x31, 0x76, 0xc2, 0x99, 0x18, 0xf2,
		0x00, 0x3f, 0x00, 0x00, 0x00, 0x03, 0xe1, 0x00,
		0x16, 0xdf, 0xd5, 0x4b, 0x00, 0x3f, 0x00, 0x00,
		0x00, 0x04, 0x25, 0x66, 0x37, 0x02, 0x8d, 0xda,
		0x00, 0x3f, 0x00, 0x03, 0x00, 0x00, 0x2c, 0xad,
		0xf3, 0x51, 0xb8, 0xbd,
	};

	const std::vector<std::uint8_t> udp_buf = {
		0x79, 0x18, 0x79, 0x18, 0x00, 0x0b, 0x48, 0xda,
	};
	// clang-format on

	const auto result = packet_deserialize(buf);
	REQUIRE(result.has_value());
	const Packet &packet = *result;

	CHECK(packet.version == 0);
	CHECK(packet.traffic_class == 0);
	CHECK(packet.flow_id == 1);
	CHECK(packet.next_hdr == SCION_PROTO_UDP);
	CHECK(packet.payload_len == 11);
	CHECK(packet.path_type == static_cast<std::uint8_t>(PathType::Scion));
	CHECK(packet.dst_addr_type == kAddrTypeT4Ip);
	CHECK(packet.src_addr_type == kAddrTypeT4Ip);
	CHECK(packet.dst_ia == 0x1ff0000000121);
	CHECK(packet.src_ia == 0x2ff0000000221);
	CHECK(packet.raw_dst_addr_length == 4);
	CHECK(std::memcmp(packet.raw_dst_addr.data(), dst_host.data(), 4) == 0);
	CHECK(packet.raw_src_addr_length == 4);
	CHECK(std::memcmp(packet.raw_src_addr.data(), src_host.data(), 4) == 0);
	CHECK(packet.path_hdr_len == path_buf.size());
	CHECK(std::memcmp(packet.path_hdr, path_buf.data(), path_buf.size()) == 0);
	CHECK(std::memcmp(udp_buf.data(), packet.payload, udp_buf.size()) == 0);

	// The packet points into the buffer, it copies nothing
	CHECK(packet.path_hdr == buf + kCmnHdrLen + packet_addr_hdr_len(packet));
	CHECK(packet.payload == buf + sizeof(buf) - packet.payload_len);
}

TEST_CASE("packet: packet_addr_type_len")
{
	CHECK(packet_addr_type_len(0) == 4);
	CHECK(packet_addr_type_len(1) == 8);
	CHECK(packet_addr_type_len(2) == 12);
	CHECK(packet_addr_type_len(3) == 16);
}

TEST_CASE("packet: serialize_scion_packet_empty_path")
{
	const Packet packet = init_empty_path_packet();

	std::array<std::uint8_t, sizeof(empty_path_packet)> buf;
	const auto len = packet_serialize(packet, buf);

	REQUIRE(len.has_value());
	CHECK(*len == EMPTY_PATH_HDR_LEN);
	CHECK(std::memcmp(buf.data(), empty_path_packet, EMPTY_PATH_HDR_LEN) == 0);
}

TEST_CASE("packet: serialize_scion_packet_buffer_too_small")
{
	const Packet packet = init_empty_path_packet();

	std::array<std::uint8_t, EMPTY_PATH_HDR_LEN - 1> buf;
	const auto len = packet_serialize(packet, buf);

	REQUIRE_FALSE(len.has_value());
	CHECK(len.error() == SCION_ERR_BUF_TOO_SMALL);
}

TEST_CASE("packet: serialize_scion_packet_header_too_large")
{
	Packet packet = init_empty_path_packet();

	// 12 + 24 + 1000 bytes exceeds the largest header the hdr_len field can express.
	packet.path_type = static_cast<std::uint8_t>(PathType::Scion);
	packet.path_hdr = nullptr;
	packet.path_hdr_len = 1000;

	std::array<std::uint8_t, sizeof(empty_path_packet)> buf;
	const auto len = packet_serialize(packet, buf);

	REQUIRE_FALSE(len.has_value());
	CHECK(len.error() == SCION_ERR_MAX_HDR_LEN_EXCEEDED);
}

TEST_CASE("packet: deserialize_scion_packet_empty_path")
{
	const auto result = packet_deserialize(empty_path_packet);
	REQUIRE(result.has_value());
	const Packet &packet = *result;

	CHECK(packet.flow_id == 1);
	CHECK(packet.next_hdr == SCION_PROTO_UDP);
	CHECK(packet.path_type == static_cast<std::uint8_t>(PathType::Empty));
	CHECK(packet.dst_ia == 0x1ff0000000121);
	CHECK(packet.src_ia == 0x2ff0000000221);
	CHECK(packet.path_hdr == nullptr);
	CHECK(packet.path_hdr_len == 0);
	CHECK(packet.payload_len == 3);
	CHECK(std::memcmp(packet.payload, "abc", 3) == 0);
}

TEST_CASE("packet: deserialize_scion_packet_shorter_than_common_header")
{
	assert_deserialize_fails(std::span(empty_path_packet, kCmnHdrLen - 1), SCION_ERR_NOT_ENOUGH_DATA);
}

TEST_CASE("packet: deserialize_scion_packet_truncated_address_header")
{
	assert_deserialize_fails(std::span(empty_path_packet, kCmnHdrLen + 15), SCION_ERR_BUF_TOO_SMALL);
}

TEST_CASE("packet: deserialize_scion_packet_hdr_len_shorter_than_headers")
{
	std::array<std::uint8_t, sizeof(empty_path_packet)> buf;
	std::memcpy(buf.data(), empty_path_packet, buf.size());
	buf[5] = (EMPTY_PATH_HDR_LEN - 4) / 4;

	assert_deserialize_fails(buf, SCION_ERR_PACKET_FIELD_INVALID);
}

TEST_CASE("packet: deserialize_scion_packet_empty_path_with_path_header")
{
	std::array<std::uint8_t, sizeof(empty_path_packet) + 4> buf;
	std::memcpy(buf.data(), empty_path_packet, EMPTY_PATH_HDR_LEN);
	buf[5] = (EMPTY_PATH_HDR_LEN + 4) / 4;
	const std::uint8_t path_header[] = { 0xde, 0xad, 0xbe, 0xef };
	std::memcpy(&buf[EMPTY_PATH_HDR_LEN], path_header, 4);
	std::memcpy(&buf[EMPTY_PATH_HDR_LEN + 4], "abc", 3);

	assert_deserialize_fails(buf, SCION_ERR_PACKET_FIELD_INVALID);
}

// The payload can continue in another buffer, so only the headers need to be in this one.
TEST_CASE("packet: deserialize_scion_packet_without_payload")
{
	const auto packet = packet_deserialize(std::span(empty_path_packet, EMPTY_PATH_HDR_LEN));
	REQUIRE(packet.has_value());

	CHECK(packet->payload_len == 3);
	CHECK(packet->payload == empty_path_packet + EMPTY_PATH_HDR_LEN);
}

TEST_CASE("packet: deserialize_scion_packet_truncated_path")
{
	std::array<std::uint8_t, EMPTY_PATH_HDR_LEN + 4> buf{};
	std::memcpy(buf.data(), empty_path_packet, EMPTY_PATH_HDR_LEN);
	buf[5] = (EMPTY_PATH_HDR_LEN + 4) / 4;
	buf[8] = static_cast<std::uint8_t>(PathType::Scion);

	assert_deserialize_fails(std::span(buf.data(), EMPTY_PATH_HDR_LEN + 2), SCION_ERR_NOT_ENOUGH_DATA);
}

// Only version 0 of the SCION header is defined.
TEST_CASE("packet: deserialize_scion_packet_unknown_version")
{
	std::array<std::uint8_t, sizeof(empty_path_packet)> buf;
	std::memcpy(buf.data(), empty_path_packet, buf.size());
	buf[0] |= 0x10;

	assert_deserialize_fails(buf, SCION_ERR_PACKET_FIELD_INVALID);
}

// Tests of the C++ helpers

TEST_CASE("packet: header_lengths")
{
	Packet packet = init_empty_path_packet();
	CHECK(packet_addr_hdr_len(packet) == 24);
	CHECK(packet_path_hdr_len(packet) == 0);
	CHECK(packet_hdr_len(packet) == EMPTY_PATH_HDR_LEN);
	CHECK(packet_len(packet) == sizeof(empty_path_packet));

	// IPv6 addresses have 16 bytes
	packet.dst_addr_type = kAddrTypeT16Ip;
	packet.src_addr_type = kAddrTypeT16Ip;
	CHECK(packet_addr_hdr_len(packet) == 2 * 8 + 2 * 16);

	packet.path_type = static_cast<std::uint8_t>(PathType::Scion);
	packet.path_hdr_len = 100;
	CHECK(packet_path_hdr_len(packet) == 100);
	CHECK(packet_hdr_len(packet) == kCmnHdrLen + 2 * 8 + 2 * 16 + 100);
}

TEST_CASE("packet: serialize_deserialize_round_trip")
{
	const Packet packet = init_empty_path_packet();

	// The serialized header, followed by the payload
	std::vector<std::uint8_t> buf(packet_len(packet));
	const auto len = packet_serialize(packet, buf);
	REQUIRE(len.has_value());
	CHECK(*len == packet_hdr_len(packet));
	std::memcpy(buf.data() + *len, packet.payload, packet.payload_len);

	const auto parsed = packet_deserialize(buf);
	REQUIRE(parsed.has_value());
	CHECK(parsed->flow_id == packet.flow_id);
	// Only the first raw_*_addr_length bytes of the addresses are set
	REQUIRE(parsed->raw_dst_addr_length == packet.raw_dst_addr_length);
	REQUIRE(parsed->raw_src_addr_length == packet.raw_src_addr_length);
	CHECK(std::memcmp(parsed->raw_dst_addr.data(), packet.raw_dst_addr.data(), packet.raw_dst_addr_length) == 0);
	CHECK(std::memcmp(parsed->raw_src_addr.data(), packet.raw_src_addr.data(), packet.raw_src_addr_length) == 0);
	CHECK(parsed->payload_len == packet.payload_len);
	CHECK(std::memcmp(parsed->payload, packet.payload, packet.payload_len) == 0);
}
