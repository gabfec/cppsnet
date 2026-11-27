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

namespace scion {

inline constexpr std::size_t kMacLen = 6;
inline constexpr std::size_t kHopLen = 12;

// The flags in the first byte of a hop field
inline constexpr std::uint8_t kHopFlagEgressRouterAlert = 0x1;
inline constexpr std::uint8_t kHopFlagIngressRouterAlert = 0x2;

// Documentation mostly taken from:
// https://github.com/scionproto/scion/blob/master/pkg/slayers/path/hopfield.go

// The Hop Field has the following format:
//
//	 0                   1                   2                   3
//	 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
//	+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//	|r r r r r r I E|    ExpTime    |           ConsIngress         |
//	+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//	|        ConsEgress             |                               |
//	+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+                               +
//	|                              MAC                              |
//	+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

/** A hop field of a SCION path (struct scion_hop_field of csnet). */
struct HopField {
	/** If set, the ingress router (in construction direction) processes the L4 payload of the packet. */
	bool ingress_router_alert = false;
	/** If set, the egress router (in construction direction) processes the L4 payload of the packet. */
	bool egress_router_alert = false;
	/**
	 * Relative expiry time of the hop field in 1/256 of a day: the absolute time in seconds is
	 * Timestamp + (1 + exp_time) * (24*60*60)/256, with the timestamp of the corresponding info field.
	 */
	std::uint8_t exp_time = 0;
	/** The ingress interface ID in construction direction. */
	std::uint16_t cons_ingress = 0;
	/** The egress interface ID in construction direction. */
	std::uint16_t cons_egress = 0;
	/** The Message Authentication Code that authenticates the hop field. */
	std::array<std::uint8_t, kMacLen> mac{};

	friend bool operator==(const HopField &, const HopField &) = default;
};

/**
 * Writes the 12 byte wire format. Bit 0x1 of the first byte is the egress alert, bit 0x2 the ingress alert, the
 * multi-byte fields are big endian. Never fails.
 */
void hop_field_serialize(std::span<std::uint8_t, kHopLen> buf, const HopField &hop_field) noexcept;

/** Reads the 12 byte wire format. Never fails. */
[[nodiscard]] HopField hop_field_deserialize(std::span<const std::uint8_t, kHopLen> buf) noexcept;

} // namespace scion
