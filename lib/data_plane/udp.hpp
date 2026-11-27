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

#include "error.hpp"
#include "scion/scion.h"

namespace scion {

/** The length of the UDP header in bytes. */
inline constexpr std::size_t kUdpHdrLen = 8;

/**
 * The header of a UDP packet carried in a SCION packet (struct scion_udp of csnet). The data is not owned:
 * udp_deserialize() points it into the buffer it reads, udp_serialize() does not use it, as only the header is
 * serialized and the data is sent from where it is.
 */
struct Udp {
	std::uint16_t src_port = 0;
	std::uint16_t dst_port = 0;
	/** The length of the data, as the header announces it. */
	std::uint16_t data_length = 0;
	/** The data, nullptr if there is none. */
	const std::uint8_t *data = nullptr;
};

/** The length of the UDP packet: kUdpHdrLen + data_length. */
[[nodiscard]] inline std::size_t udp_len(const Udp &udp) noexcept
{
	return kUdpHdrLen + udp.data_length;
}

/**
 * Serializes the header of a UDP packet (source port, destination port, length, checksum 0), without the data, which
 * can be sent from where it is. Returns the length of the header. Errors: SCION_ERR_MSG_TOO_LARGE if the length does
 * not fit into 16 bits, SCION_ERR_BUF_TOO_SMALL if the buffer is shorter than the header.
 */
[[nodiscard]] Result<std::size_t> udp_serialize(const Udp &udp, std::span<std::uint8_t> buf);

/**
 * Deserializes the header of a UDP packet, without copying the data. The buffer does not need to contain the data,
 * for example if it continues in another buffer: data points to where it starts in the buffer and data_length is the
 * length the header announces. Errors: SCION_ERR_NOT_ENOUGH_DATA if the buffer is shorter than the header,
 * SCION_ERR_PACKET_FIELD_INVALID if the announced length is shorter than the header.
 */
[[nodiscard]] Result<Udp> udp_deserialize(std::span<const std::uint8_t> buf);

} // namespace scion
