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

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

#include "common/isd_as.hpp"
#include "data_plane/path.hpp"
#include "error.hpp"
#include "scion/scion.h"

namespace scion {

/** The length of a line of the SCION header in bytes: header lengths are multiples of it. */
inline constexpr std::uint8_t kLineLen = 4;
/** The length of the common header in bytes. */
inline constexpr std::uint16_t kCmnHdrLen = 12;
/** The maximum length of the SCION header in bytes (255 lines). */
inline constexpr std::size_t kMaxHdrLen = 255 * kLineLen;

// AddrType indicates the type of a host address in the SCION header.
// The AddrType consists of a sub-type and length part, both two bits wide.
// The four possible lengths are 4B (0), 8B (1), 12B (2), or 16B (3) bytes.
// There are four possible sub-types per address length.
// Documentation copied from:
// https://github.com/scionproto/scion/blob/a1ed6246ecd6beae9c82544032de4f9fecab1058/pkg/slayers/scion.go#L51
inline constexpr std::size_t kMaxRawAddrLen = 16;

inline constexpr std::uint8_t kAddrTypeT4Ip = 0; // T = 0, L = 0
inline constexpr std::uint8_t kAddrTypeT16Ip = 3; // T = 0, L = 3

/**
 * The header of a SCION packet (struct scion_packet of csnet). Documentation copied from
 * https://github.com/scionproto/scion/blob/a1ed6246ecd6beae9c82544032de4f9fecab1058/pkg/slayers/scion.go#L90
 *
 * The packet owns nothing, so it is a plain value: the path header points to the path that the packet is sent over
 * or into the buffer that the packet was deserialized from, and so does the payload. Serializing writes only the
 * common and the address header, the path and the payload are sent from where they are.
 */
struct Packet {
	/** The version of the SCION header. Currently only 0 is supported. */
	std::uint8_t version = 0;
	/** The traffic class (RFC 2474, RFC 3168). */
	std::uint8_t traffic_class = 0;
	/** A 20-bit flow label, mandatory to be set. */
	std::uint32_t flow_id = 0;
	/** The type of the first header after the SCION header: a layer-4 protocol number, e.g. 17 for UDP. */
	std::uint8_t next_hdr = 0;
	/** The length of the payload (extension headers and the L4 payload) in bytes. */
	std::uint16_t payload_len = 0;
	/** The type of the path in this header, a PathType value. */
	std::uint8_t path_type = 0;
	/** The type/length of the destination address (4 bit), see kAddrType*. */
	std::uint8_t dst_addr_type = 0;
	/** The type/length of the source address (4 bit). */
	std::uint8_t src_addr_type = 0;
	scion_ia dst_ia = 0;
	scion_ia src_ia = 0;
	/**
	 * The raw destination host address, raw_dst_addr_length = packet_addr_type_len(dst_addr_type) bytes. Only those
	 * bytes are set: the arrays of the addresses are not initialized, so that packet_deserialize() for every received
	 * packet does not first zero the whole struct (with rep stos, which is slow for small sizes).
	 */
	std::array<std::uint8_t, kMaxRawAddrLen> raw_dst_addr;
	std::uint8_t raw_dst_addr_length = 0;
	/** The raw source host address, raw_src_addr_length bytes. */
	std::array<std::uint8_t, kMaxRawAddrLen> raw_src_addr;
	std::uint8_t raw_src_addr_length = 0;
	/** The path header, nullptr for an empty path. Not owned. */
	const std::uint8_t *path_hdr = nullptr;
	std::uint16_t path_hdr_len = 0;
	/** The payload, set by packet_deserialize() to where it starts in the buffer. Not owned. */
	const std::uint8_t *payload = nullptr;
};

/** The number of bytes of a raw address of the given address type: kLineLen * (1 + (addr_type & 0x3)). */
[[nodiscard]] constexpr std::uint8_t packet_addr_type_len(std::uint8_t addr_type) noexcept
{
	return static_cast<std::uint8_t>(kLineLen * (1 + (addr_type & 0x3)));
}

/** The length of the address header: both ISD-ASes plus both raw addresses (by their types). */
[[nodiscard]] std::uint16_t packet_addr_hdr_len(const Packet &packet) noexcept;

/** The length of the path header. */
[[nodiscard]] std::uint16_t packet_path_hdr_len(const Packet &packet) noexcept;

/** The length of the whole SCION header: common header + address header + path header. */
[[nodiscard]] std::uint16_t packet_hdr_len(const Packet &packet) noexcept;

/** The length of the packet: header + payload_len. */
[[nodiscard]] std::size_t packet_len(const Packet &packet) noexcept;

/**
 * Serializes the common and the address header of a packet, without the path header and the payload that follow
 * them, which can be sent from where they are (e.g. with the vectors of sendmsg). The header length in the common
 * header includes the path. Returns the number of bytes written; kMaxHdrLen bytes are always enough.
 * Errors: SCION_ERR_MAX_HDR_LEN_EXCEEDED if the header is longer than kMaxHdrLen, SCION_ERR_BUF_TOO_SMALL if the
 * headers do not fit into the buffer.
 */
[[nodiscard]] Result<std::size_t> packet_serialize(const Packet &packet, std::span<std::uint8_t> buf);

/**
 * Deserializes the SCION header of a packet without allocating memory: the path header and the payload point into
 * the buffer. The buffer does not need to contain the payload (e.g. if it continues in another buffer), payload_len is
 * the length that the header announces. Errors: SCION_ERR_NOT_ENOUGH_DATA if the buffer is shorter than the header,
 * SCION_ERR_BUF_TOO_SMALL if it is shorter than the address header, SCION_ERR_PACKET_FIELD_INVALID if the version
 * is not 0, the header length is invalid or an empty path has a path header.
 */
[[nodiscard]] Result<Packet> packet_deserialize(std::span<const std::uint8_t> buf);

} // namespace scion
