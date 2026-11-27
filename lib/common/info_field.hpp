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

namespace scion {

// Implementation of InfoField.
// Mostly in line with the GO implementation. Documentation also taken from the GO implementation.
// https://github.com/scionproto/scion/blob/master/pkg/slayers/path/infofield.go (Last visited May 30th 2024)

/** The size of an InfoField in bytes. */
inline constexpr std::size_t kInfoLen = 8;

// The flags in the first byte of an info field
inline constexpr std::uint8_t kInfoFlagConsDir = 0x1;
inline constexpr std::uint8_t kInfoFlagPeer = 0x2;

//	 0                   1                   2                   3
//	 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
//	+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//	|r r r r r r P C|      RSV      |             SegID             |
//	+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//	|                           Timestamp                           |
//	+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

/** The InfoField used in the SCION and OneHop path types (struct scion_info_field of csnet). */
struct InfoField {
	/** The peering flag. If true, the forwarding path is built as a peering path. */
	bool peer = false;
	/** The construction direction flag. If true, the hop fields are in the direction they were constructed in. */
	bool cons_dir = false;
	/** An updatable field required for the MAC-chaining mechanism. */
	std::uint16_t seg_id = 0;
	/** Unix time (seconds) at which the initiator of the beacon created it. */
	std::uint32_t timestamp = 0;

	friend bool operator==(const InfoField &, const InfoField &) = default;
};

/** Writes the 8 byte wire format: 0x1 = cons_dir, 0x2 = peer, reserved byte 0, then seg_id and timestamp. */
void info_field_serialize(std::span<std::uint8_t, kInfoLen> buf, const InfoField &info_field) noexcept;

/** Reads the 8 byte wire format. */
[[nodiscard]] InfoField info_field_deserialize(std::span<const std::uint8_t, kInfoLen> buf) noexcept;

} // namespace scion
