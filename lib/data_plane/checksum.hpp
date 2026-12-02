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

#include <cstddef>
#include <cstdint>
#include <span>
#include <sys/uio.h>

#include "data_plane/packet.hpp"

namespace scion {

/**
 * The checksum of a SCION upper-layer message, such as a UDP datagram or an SCMP message (struct scion_checksum of
 * csnet): the internet checksum (RFC 1071) over a pseudo-header of the SCION header and the message, see
 * https://docs.scion.org/en/latest/protocols/scion-header.html#pseudo-header-for-upper-layer-checksum
 *
 * The message can be added in parts of any length, for example the vectors of a message that is sent.
 */
struct Checksum {
	/** The sum of the 16-bit words, not folded yet. */
	std::uint64_t sum = 0;
	/** Whether an odd number of bytes was added, so the next byte is the low byte of a word. */
	bool odd = false;
};

/**
 * Starts the checksum of an upper-layer message of a packet with the pseudo-header: the ISD-ASes and host addresses
 * of the packet, the length of the message and its protocol.
 */
[[nodiscard]] Checksum checksum_init(
	const Packet &packet, std::uint32_t upper_layer_len, std::uint8_t protocol) noexcept;

/** Adds a part of the message to the checksum. */
void checksum_add(Checksum &checksum, std::span<const std::uint8_t> buf) noexcept;

/** Adds the first len bytes of the vectors to the checksum, or all of them if they are shorter. */
void checksum_add_iov(Checksum &checksum, std::span<const iovec> iov, std::size_t len) noexcept;

/**
 * The checksum of the message, to be stored in it. Added over a message that contains its checksum, the result is 0
 * if the checksum is correct.
 */
[[nodiscard]] std::uint16_t checksum_finish(const Checksum &checksum) noexcept;

} // namespace scion
