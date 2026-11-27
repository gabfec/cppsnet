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
#include <optional>
#include <string>
#include <sys/time.h>
#include <unordered_map>
#include <vector>

#include "common/hop_field.hpp"
#include "scion/scion.h"
#include "scion/scion_path.h"

namespace scion {

/**
 * Latencies of an AS entry. The keys are interface IDs, see the documentation of the StaticInfoExtension message in
 * proto/proto/control_plane/v1/seg_extensions.proto. Empty maps mean that the AS entry has no latency information
 * (csnet used NULL pointers for that).
 */
struct LatencyInfo {
	/** Latency between the construction-egress interface and the key interface. */
	std::unordered_map<std::uint64_t, timeval> intra;
	/** Latency between the local interface (key) and the interface in the neighbor AS. */
	std::unordered_map<std::uint64_t, timeval> inter;
};

/** Bandwidths in kbit/s of an AS entry, keyed like LatencyInfo. */
struct BandwidthInfo {
	std::unordered_map<std::uint64_t, std::uint64_t> intra;
	std::unordered_map<std::uint64_t, std::uint64_t> inter;
};

/** Geographical coordinates of a router (struct scion_geo_coordinates of the C API, but with an owned address). */
struct GeoCoordinates {
	float latitude = 0;
	float longitude = 0;
	std::optional<std::string> address;
};

/** The static info extension of an AS entry (struct scion_static_info_extension of csnet). */
struct StaticInfoExtension {
	LatencyInfo latency;
	BandwidthInfo bandwidth;
	/** Keyed by interface ID. */
	std::unordered_map<std::uint64_t, GeoCoordinates> geo;
	/** Keyed by interface ID. */
	std::unordered_map<std::uint64_t, scion_link_type> link_type;
	/** Number of AS internal hops, keyed by the interface ID of the other interface. */
	std::unordered_map<std::uint64_t, std::uint32_t> internal_hops;
	/** A generic note. std::nullopt if the AS entry has none. */
	std::optional<std::string> note;
};

/** The extensions of an AS entry. Other extensions than the static info are not supported. */
struct PathSegmentExtensions {
	StaticInfoExtension static_info;
};

/** The information to create a regular data plane hop. */
struct HopEntry {
	HopField hop_field;
	/** The MTU on the ingress link. */
	std::uint16_t ingress_mtu = 0;
};

/** The information to create a data plane hop over a peering link. */
struct PeerEntry {
	HopField hop_field;
	/** The ISD-AS of the peering AS. */
	scion_ia peer = 0;
	/** The interface ID of the peering link on the remote peering AS side. */
	std::uint16_t peer_interface = 0;
	/** The MTU on the peering link. */
	std::uint16_t peer_mtu = 0;
};

/** An AS entry of a path segment (struct scion_as_entry of csnet). Value type, owns everything. */
struct AsEntry {
	/** The ISD-AS this entry belongs to. */
	scion_ia local = 0;
	/** The ISD-AS of the downstream AS. */
	scion_ia next = 0;
	/** The entry to create regular data plane paths. */
	HopEntry hop_entry;
	/** The entries to create peering data plane paths. */
	std::vector<PeerEntry> peer_entries;
	/** The AS internal MTU. */
	std::uint16_t mtu = 0;
	PathSegmentExtensions extensions;
};

/**
 * The memory an AS entry uses in bytes, for diagnostics and the tests. Exactly:
 * sizeof(AsEntry) + peer_entries.size() * sizeof(PeerEntry)
 * + for each of the seven maps of the static info (latency.intra, latency.inter, bandwidth.intra, bandwidth.inter, geo,
 *   link_type, internal_hops): size() * (sizeof(key_type) + sizeof(mapped_type))
 * + the length of every geo address and of the note (size() of the strings, not capacity()).
 */
[[nodiscard]] std::size_t byte_size(const AsEntry &as_entry) noexcept;

} // namespace scion
