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
#include <span>
#include <sys/uio.h>

#include "data_plane/checksum.hpp"
#include "data_plane/packet.hpp"
#include "testing.hpp"
#include "util/endian.hpp"

namespace {

using scion::Checksum;
using scion::Packet;

// The packets were serialized by the slayers package of the Go implementation of SCION (v0.14.0), with checksums,
// from 2-ff00:0:222 to 1-ff00:0:110 over an empty path.

// UDP from 198.51.100.7:40000 to 192.0.2.1:30041 with the data "hello", checksum 0xbcf4
// clang-format off
const std::uint8_t udp_ipv4_packet[] = {
	0x00, 0x00, 0x00, 0x01, 0x11, 0x09, 0x00, 0x0d,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0xff, 0x00,
	0x00, 0x00, 0x01, 0x10, 0x00, 0x02, 0xff, 0x00,
	0x00, 0x00, 0x02, 0x22, 0xc0, 0x00, 0x02, 0x01,
	0xc6, 0x33, 0x64, 0x07, 0x9c, 0x40, 0x75, 0x59,
	0x00, 0x0d, 0xbc, 0xf4, 0x68, 0x65, 0x6c, 0x6c,
	0x6f,
};

// UDP from [2001:db8::2]:40000 to [2001:db8::1]:30041 with the data "hello", checksum 0x4dbc
const std::uint8_t udp_ipv6_packet[] = {
	0x00, 0x00, 0x00, 0x01, 0x11, 0x0f, 0x00, 0x0d,
	0x00, 0x33, 0x00, 0x00, 0x00, 0x01, 0xff, 0x00,
	0x00, 0x00, 0x01, 0x10, 0x00, 0x02, 0xff, 0x00,
	0x00, 0x00, 0x02, 0x22, 0x20, 0x01, 0x0d, 0xb8,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x01, 0x20, 0x01, 0x0d, 0xb8,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x02, 0x9c, 0x40, 0x75, 0x59,
	0x00, 0x0d, 0x4d, 0xbc, 0x68, 0x65, 0x6c, 0x6c,
	0x6f,
};

// SCMP echo request from 198.51.100.7 to 192.0.2.1, identifier 0x1234, sequence number 7 and the data "abc", checksum
// 0xbb18
const std::uint8_t scmp_echo_packet[] = {
	0x00, 0x00, 0x00, 0x01, 0xca, 0x09, 0x00, 0x0b,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0xff, 0x00,
	0x00, 0x00, 0x01, 0x10, 0x00, 0x02, 0xff, 0x00,
	0x00, 0x00, 0x02, 0x22, 0xc0, 0x00, 0x02, 0x01,
	0xc6, 0x33, 0x64, 0x07, 0x80, 0x00, 0xbb, 0x18,
	0x12, 0x34, 0x00, 0x07, 0x61, 0x62, 0x63,
};
// clang-format on

constexpr std::size_t kUdpChecksumOffset = 6;
constexpr std::size_t kScmpChecksumOffset = 2;

Packet deserialize(std::span<const std::uint8_t> buf)
{
	auto packet = scion::packet_deserialize(buf);
	REQUIRE(packet.has_value());
	return *packet;
}

// Computes the checksum of the message of a packet with its checksum field set to 0, as a sender does.
void assert_checksum(std::span<const std::uint8_t> buf, std::size_t checksum_offset, std::uint16_t expected)
{
	const Packet packet = deserialize(buf);
	CHECK(buf.size() == scion::packet_len(packet));

	std::array<std::uint8_t, UINT8_MAX> message;
	REQUIRE(packet.payload_len <= message.size());
	std::memcpy(message.data(), packet.payload, packet.payload_len);
	scion::store_be16(message.data() + checksum_offset, 0);

	Checksum checksum = scion::checksum_init(packet, packet.payload_len, packet.next_hdr);
	scion::checksum_add(checksum, { message.data(), packet.payload_len });
	CHECK(scion::checksum_finish(checksum) == expected);
}

// Adds the message of a packet with its checksum to the checksum, as a receiver does.
std::uint16_t verify(std::span<const std::uint8_t> buf)
{
	const Packet packet = deserialize(buf);

	Checksum checksum = scion::checksum_init(packet, packet.payload_len, packet.next_hdr);
	scion::checksum_add(checksum, { packet.payload, packet.payload_len });
	return scion::checksum_finish(checksum);
}

TEST_CASE("checksum: checksum_udp_ipv4")
{
	assert_checksum(udp_ipv4_packet, kUdpChecksumOffset, 0xbcf4);
}

TEST_CASE("checksum: checksum_udp_ipv6")
{
	assert_checksum(udp_ipv6_packet, kUdpChecksumOffset, 0x4dbc);
}

TEST_CASE("checksum: checksum_scmp")
{
	assert_checksum(scmp_echo_packet, kScmpChecksumOffset, 0xbb18);
}

TEST_CASE("checksum: checksum_verifies_correct_messages")
{
	CHECK(verify(udp_ipv4_packet) == 0);
	CHECK(verify(udp_ipv6_packet) == 0);
	CHECK(verify(scmp_echo_packet) == 0);
}

// The checksum covers the pseudo-header, so a change of an address is detected as well as a change of the message.
TEST_CASE("checksum: checksum_detects_changes")
{
	const std::size_t offsets[] = {
		12, // destination ISD-AS
		20, // source ISD-AS
		28, // destination host
		32, // source host
		36, // UDP source port
		sizeof(udp_ipv4_packet) - 1, // last byte of the data
	};

	for (const std::size_t offset : offsets) {
		std::array<std::uint8_t, sizeof(udp_ipv4_packet)> buf;
		std::memcpy(buf.data(), udp_ipv4_packet, buf.size());
		buf[offset] ^= 0x01;
		CHECK(verify(buf) != 0);
	}
}

// Parts of odd lengths continue the words where the part before them ended.
TEST_CASE("checksum: checksum_in_parts")
{
	const Packet packet = deserialize(udp_ipv6_packet);
	auto *message = const_cast<std::uint8_t *>(packet.payload);

	const iovec iov[] = {
		{ message, 1 },
		{ message + 1, 0 },
		{ message + 1, 4 },
		{ message + 5, 3 },
		{ message + 8, 5 },
	};

	Checksum checksum = scion::checksum_init(packet, packet.payload_len, packet.next_hdr);
	scion::checksum_add_iov(checksum, iov, packet.payload_len);
	CHECK(scion::checksum_finish(checksum) == 0);
}

// Only the first len bytes of the vectors are added.
TEST_CASE("checksum: checksum_iov_stops_at_length")
{
	const Packet packet = deserialize(udp_ipv4_packet);

	std::array<std::uint8_t, 32> message;
	std::memcpy(message.data(), packet.payload, packet.payload_len);
	std::memset(message.data() + packet.payload_len, 0xff, message.size() - packet.payload_len);
	const iovec iov = { message.data(), message.size() };

	Checksum checksum = scion::checksum_init(packet, packet.payload_len, packet.next_hdr);
	scion::checksum_add_iov(checksum, { &iov, 1 }, packet.payload_len);
	CHECK(scion::checksum_finish(checksum) == 0);
}

// Tests of the C++ port

// The sum of the 16-bit big-endian words of a buffer, one word at a time, padded with 0 (RFC 1071).
std::uint16_t reference_checksum(std::span<const std::uint8_t> buf)
{
	std::uint64_t sum = 0;
	for (std::size_t i = 0; i < buf.size(); i += 2) {
		sum += static_cast<std::uint64_t>(buf[i]) << 8 | (i + 1 < buf.size() ? buf[i + 1] : 0);
	}
	while (sum > 0xffff) {
		sum = (sum >> 16) + (sum & 0xffff);
	}
	return static_cast<std::uint16_t>(~sum);
}

// Messages longer than the rounds of 32 bytes, with words that carry, added whole and in two parts of any length.
TEST_CASE("checksum: checksum_of_long_messages")
{
	std::array<std::uint8_t, 300> message;
	for (std::size_t i = 0; i < message.size(); i++) {
		message[i] = static_cast<std::uint8_t>(i % 3 == 0 ? 0xff : i * 37);
	}

	for (std::size_t len = 0; len <= message.size(); len++) {
		const std::span<const std::uint8_t> part(message.data(), len);
		Checksum whole;
		scion::checksum_add(whole, part);
		CHECK(scion::checksum_finish(whole) == reference_checksum(part));

		const std::size_t split = len * 7 / 11;
		Checksum parts;
		scion::checksum_add(parts, part.first(split));
		scion::checksum_add(parts, part.subspan(split));
		CHECK(scion::checksum_finish(parts) == reference_checksum(part));
	}
}

// All bytes 0xff, so that the 64-bit sums of the rounds carry.
TEST_CASE("checksum: checksum_of_all_ones")
{
	std::array<std::uint8_t, 65000> message;
	message.fill(0xff);

	Checksum checksum;
	scion::checksum_add(checksum, message);
	CHECK(scion::checksum_finish(checksum) == reference_checksum(message));
}

} // namespace
