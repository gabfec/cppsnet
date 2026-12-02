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

#include "data_plane/packet.hpp"

#include <cassert>
#include <cstring>

#include "util/endian.hpp"

namespace scion {

std::uint16_t packet_addr_hdr_len(const Packet &packet) noexcept
{
	return static_cast<std::uint16_t>(
		2 * kIaBytes + packet_addr_type_len(packet.dst_addr_type) + packet_addr_type_len(packet.src_addr_type));
}

std::uint16_t packet_path_hdr_len(const Packet &packet) noexcept
{
	return packet.path_hdr_len;
}

std::uint16_t packet_hdr_len(const Packet &packet) noexcept
{
	return static_cast<std::uint16_t>(kCmnHdrLen + packet_addr_hdr_len(packet) + packet_path_hdr_len(packet));
}

std::size_t packet_len(const Packet &packet) noexcept
{
	return packet_hdr_len(packet) + static_cast<std::size_t>(packet.payload_len);
}

// ---------------------------------------------------------------------------------------------------------------
// Serialize SCION packet

Result<std::size_t> packet_serialize(const Packet &packet, std::span<std::uint8_t> buf)
{
	const std::size_t total_hdr_len = static_cast<std::size_t>(kCmnHdrLen) + packet_addr_hdr_len(packet)
									  + packet_path_hdr_len(packet);
	const std::size_t cmn_addr_hdr_len = kCmnHdrLen + static_cast<std::size_t>(packet_addr_hdr_len(packet));

	if (total_hdr_len > kMaxHdrLen) {
		return fail(SCION_ERR_MAX_HDR_LEN_EXCEEDED);
	}

	// header must be a multiple of line length. (i.e. header has to be 4 bytes aligned)
	assert(total_hdr_len % kLineLen == 0);

	if (cmn_addr_hdr_len > buf.size()) {
		// buffer is not big enough.
		return fail(SCION_ERR_BUF_TOO_SMALL);
	}

	std::uint8_t *out = buf.data();

	// Common Header
	const std::uint32_t first_line = static_cast<std::uint32_t>(packet.version) << 28
									 | static_cast<std::uint32_t>(packet.traffic_class) << 20
									 | (packet.flow_id & 0xfffff);
	store_be32(out, first_line);

	out[4] = packet.next_hdr;
	// hdr_len is the length of the SCION header in multiples of 4 bytes. The SCION header length is
	// computed as hdr_len * 4 bytes.
	out[5] = static_cast<std::uint8_t>(total_hdr_len / 4);

	store_be16(out + 6, packet.payload_len);

	out[8] = packet.path_type;
	out[9] = static_cast<std::uint8_t>(packet.dst_addr_type << 4 | packet.src_addr_type);
	store_be16(out + 10, 0);

	// Addr Header
	std::size_t offset = kCmnHdrLen;
	store_be64(out + offset, packet.dst_ia);
	offset += kIaBytes;
	store_be64(out + offset, packet.src_ia);
	offset += kIaBytes;

	const std::uint8_t dst_addr_bytes = packet_addr_type_len(packet.dst_addr_type);
	assert(dst_addr_bytes == packet.raw_dst_addr_length);
	(void)std::memcpy(out + offset, packet.raw_dst_addr.data(), dst_addr_bytes);
	offset += dst_addr_bytes;

	const std::uint8_t src_addr_bytes = packet_addr_type_len(packet.src_addr_type);
	assert(src_addr_bytes == packet.raw_src_addr_length);
	(void)std::memcpy(out + offset, packet.raw_src_addr.data(), src_addr_bytes);

	return cmn_addr_hdr_len;
}

// ---------------------------------------------------------------------------------------------------------------
// Deserialize SCION packet

namespace {

// Decodes the destination and source ISD-AS-Host address triples. The address types must be set in the packet.
// Comment taken from:
// https://github.com/scionproto/scion/blob/a1ed6246ecd6beae9c82544032de4f9fecab1058/pkg/slayers/scion.go#L199
Error deserialize_addr_hdr(std::span<const std::uint8_t> buf, Packet &packet)
{
	if (buf.size() < packet_addr_hdr_len(packet)) {
		return SCION_ERR_BUF_TOO_SMALL;
	}

	const std::uint8_t *in = buf.data();
	packet.dst_ia = load_be64(in);
	std::size_t offset = kIaBytes;

	packet.src_ia = load_be64(in + offset);
	offset += kIaBytes;

	packet.raw_dst_addr_length = packet_addr_type_len(packet.dst_addr_type);
	(void)std::memcpy(packet.raw_dst_addr.data(), in + offset, packet.raw_dst_addr_length);
	offset += packet.raw_dst_addr_length;

	packet.raw_src_addr_length = packet_addr_type_len(packet.src_addr_type);
	(void)std::memcpy(packet.raw_src_addr.data(), in + offset, packet.raw_src_addr_length);

	return kOk;
}

} // namespace

Result<Packet> packet_deserialize(std::span<const std::uint8_t> buf)
{
	if (buf.size() < kCmnHdrLen) {
		// Packet shorter than common header, i.e. incomplete packet
		return fail(SCION_ERR_NOT_ENOUGH_DATA);
	}

	const std::uint8_t *in = buf.data();

	Packet packet;
	const std::uint32_t firstline = load_be32(in);

	packet.version = static_cast<std::uint8_t>(firstline >> 28 & 0xff);
	if (packet.version != 0) {
		// Only version 0 of the SCION header is defined
		return fail(SCION_ERR_PACKET_FIELD_INVALID);
	}

	packet.traffic_class = static_cast<std::uint8_t>(firstline >> 20 & 0xff);
	packet.flow_id = firstline & 0xfffff;
	packet.next_hdr = in[4];
	packet.payload_len = load_be16(in + 6);
	packet.path_type = in[8];
	packet.dst_addr_type = in[9] >> 4 & 0xf;
	packet.src_addr_type = in[9] & 0xf;

	const Error err = deserialize_addr_hdr(buf.subspan(kCmnHdrLen), packet);
	if (err != kOk) {
		return fail(err);
	}

	const std::size_t addr_hdr_len = packet_addr_hdr_len(packet);
	std::size_t current_offset = kCmnHdrLen + addr_hdr_len;
	const std::size_t hdr_bytes = static_cast<std::size_t>(in[5]) * kLineLen;
	const std::size_t hdr_bytes_without_path = kCmnHdrLen + addr_hdr_len;

	if (hdr_bytes_without_path > hdr_bytes) {
		// packet hdr_len invalid
		return fail(SCION_ERR_PACKET_FIELD_INVALID);
	}

	const std::size_t path_hdr_len = hdr_bytes - hdr_bytes_without_path;

	if (packet.path_type == static_cast<std::uint8_t>(PathType::Empty) && path_hdr_len != 0) {
		// an empty path has no path header
		return fail(SCION_ERR_PACKET_FIELD_INVALID);
	}

	if (current_offset + path_hdr_len > buf.size()) {
		// missing part of the path
		return fail(SCION_ERR_NOT_ENOUGH_DATA);
	}

	packet.path_hdr = path_hdr_len > 0 ? in + current_offset : nullptr;
	packet.path_hdr_len = static_cast<std::uint16_t>(path_hdr_len);
	current_offset += path_hdr_len;

	packet.payload = in + current_offset;

	return packet;
}

} // namespace scion
