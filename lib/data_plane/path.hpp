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
#include <memory>
#include <span>
#include <vector>

#include "common/hop_field.hpp"
#include "common/info_field.hpp"
#include "common/isd_as.hpp"
#include "control_plane/path_metadata.hpp"
#include "data_plane/underlay.hpp"
#include "error.hpp"
#include "scion/scion.h"
#include "scion/scion_path.h"
#include "scion/scion_scmp.h"

namespace scion {

inline constexpr std::size_t kMaxInfs = 3;
inline constexpr std::size_t kMaxHops = 64;
/** The length of the path meta header in bytes. */
inline constexpr std::size_t kMetaLen = 4;

/** The type of a path, the values are the ones of the SCION header (SCION_PATH_TYPE_* of csnet). */
enum class PathType : std::uint8_t { Empty = 0, Scion = 1 };

/** The serialized path of a SCION packet: meta header, info fields and hop fields. Empty for an empty path. */
using PathRaw = std::vector<std::uint8_t>;

/** The meta header of a SCION path (struct scion_path_meta_hdr of csnet). */
struct PathMetaHdr {
	std::uint8_t curr_inf = 0;
	std::uint8_t curr_hf = 0;
	std::array<std::uint8_t, 3> seg_len{};

	friend bool operator==(const PathMetaHdr &, const PathMetaHdr &) = default;
};

} // namespace scion

/**
 * A path through the SCION network, the type behind the opaque struct scion_path of the C API (struct scion_path of
 * csnet). It is defined at global scope under its C name so that the extern "C" functions need no casts; use the alias
 * scion::Path in C++ code. Move only.
 *
 * Paths created by the control plane have metadata and a raw path. Empty paths (source = destination) have neither.
 * Paths made from a received packet have a raw path but no metadata.
 */
struct scion_path {
	scion_ia src = 0;
	scion_ia dst = 0;
	/** The first hop in the underlay: a border router of the local AS. */
	scion::Underlay underlay_next_hop{};
	scion::PathType path_type = scion::PathType::Empty;
	/** The serialized path, empty for PathType::Empty. */
	scion::PathRaw raw_path;
	/** The metadata, nullptr if there is none (empty paths, paths of received packets, reversed paths). */
	std::unique_ptr<scion::PathMetadata> metadata;
	std::uint32_t weight = 0;
	/** The monotonic time in nanoseconds at which an SCMP error reported the path as down, 0 if it was not. */
	std::uint64_t down_since = 0;
};

namespace scion {

using Path = ::scion_path;

/** A SCION path decoded into its meta header, info fields and hop fields (struct scion_path_fields of csnet). */
struct PathFields {
	PathMetaHdr hdr;
	std::uint8_t num_inf = 0;
	std::uint8_t num_hf = 0;
	std::array<InfoField, kMaxInfs> info_fields{};
	std::array<HopField, kMaxHops> hop_fields{};

	[[nodiscard]] std::span<const InfoField> infos() const noexcept
	{
		return { info_fields.data(), num_inf };
	}
	[[nodiscard]] std::span<const HopField> hops() const noexcept
	{
		return { hop_fields.data(), num_hf };
	}
};

/** The length of the longest SCION path: the meta header, kMaxInfs info fields and kMaxHops hop fields. */
inline constexpr std::size_t kMaxPathLen = kMetaLen + kMaxInfs * kInfoLen + kMaxHops * kHopLen;

/**
 * Creates an empty path whose raw path has room for the longest SCION path, so that receiving packets on it does not
 * allocate memory (scion_path_create()).
 */
[[nodiscard]] Result<std::unique_ptr<Path>> path_create();

/**
 * Replaces the content of a path with a raw header, for example the one of the path that a packet was received on.
 * The raw header is copied into the raw path of the path, whose buffer is reused, so memory is only allocated if it
 * is too small. The metadata, the weight and the down mark are reset.
 */
[[nodiscard]] Error path_set_raw(
	Path &path, scion_ia src, scion_ia dst, PathType path_type, std::span<const std::uint8_t> raw);

/**
 * Initializes the raw path from a meta header, info fields and hop fields: serializes them with path_serialize().
 * The length is kMetaLen + info_fields.size() * kInfoLen + hop_fields.size() * kHopLen.
 */
[[nodiscard]] Result<PathRaw> path_raw_init(
	const PathMetaHdr &hdr, std::span<const InfoField> info_fields, std::span<const HopField> hop_fields);

/**
 * Reverses a raw path in place, to answer a packet with the path it came with: reverses the order of the info fields
 * and hop fields in the raw bytes, swaps the segment lengths of the first and last segment, flips the construction
 * direction flags and updates curr_inf and curr_hf (curr = count - curr - 1). Nothing is allocated. An empty path
 * stays empty. Errors: SCION_ERR_NOT_ENOUGH_DATA, SCION_ERR_META_HDR_INVALID as path_deserialize().
 */
[[nodiscard]] Error path_raw_reverse(PathRaw &path);

/** Zero-initialized meta header. */
[[nodiscard]] inline PathMetaHdr path_meta_hdr_init() noexcept
{
	return PathMetaHdr{};
}

/**
 * Writes the 4 byte meta header: curr_inf in bits 31-30, curr_hf in bits 29-24 (6 bits), the three segment lengths in
 * 6 bits each at bits 17-12, 11-6 and 5-0, big endian. Values are masked to their widths.
 */
void path_meta_hdr_serialize(std::span<std::uint8_t, kMetaLen> buf, const PathMetaHdr &hdr) noexcept;

/** Reads the 4 byte meta header. */
[[nodiscard]] PathMetaHdr path_meta_hdr_deserialize(std::span<const std::uint8_t, kMetaLen> buf) noexcept;

/**
 * Serializes a path: the meta header, then the info fields, then the hop fields.
 * @param buf Must have at least kMetaLen + info_fields.size() * kInfoLen + hop_fields.size() * kHopLen bytes,
 * otherwise SCION_ERR_BUF_TOO_SMALL is returned.
 */
[[nodiscard]] Error path_serialize(const PathMetaHdr &hdr, std::span<const InfoField> info_fields,
	std::span<const HopField> hop_fields, std::span<std::uint8_t> buf);

/**
 * Deserializes a path into fields, without allocating memory. Errors: SCION_ERR_NOT_ENOUGH_DATA if the buffer is
 * shorter than the meta header or than the fields the meta header announces, SCION_ERR_META_HDR_INVALID if a segment
 * length is 0 although a later one is not, or if the path has more than kMaxHops hop fields.
 */
[[nodiscard]] Error path_deserialize(std::span<const std::uint8_t> buf, PathFields &fields);

/**
 * Checks if two paths are the same. Paths are the same if they use the same interfaces, whatever their expiry times
 * and MAC fields are. Paths without metadata are the same if neither has metadata and they have the same type.
 */
[[nodiscard]] bool path_is_same(const Path &a, const Path &b);

/**
 * Checks if an SCMP error affects a path. An external interface error affects the paths that use the interface. An
 * internal connectivity error affects the paths that pass through the AS between the two interfaces. Paths without
 * metadata are never affected.
 */
[[nodiscard]] bool path_is_affected_by_scmp_error(const Path &path, const scion_scmp_error &error);

/**
 * Reverses a path to answer a packet with it (scion_path_reverse()): swaps the source and the destination and reverses
 * the raw path. The metadata is dropped, it describes the other direction. Errors: those of path_raw_reverse(),
 * SCION_ERR_PATH_TYPE_INVALID for an unknown path type.
 */
[[nodiscard]] Error path_reverse(Path &path);

/**
 * Sets the router alert flag of the hop field of an interface of a path and clears the others
 * (scion_path_set_router_alert()). Errors: SCION_ERR_PATH_TYPE_INVALID for a path without hops,
 * SCION_ERR_INDEX_OUT_OF_RANGE if the path has no such interface.
 */
[[nodiscard]] Error path_set_router_alert(Path &path, std::size_t interface_index);

/** The number of hops (ASes) of a path, 0 for an empty path or a path without metadata (scion_path_get_numhops()). */
[[nodiscard]] std::size_t path_numhops(const Path &path) noexcept;

/** Prints a path like "Hops: [1-ff00:0:110 2>1 1-ff00:0:111] MTU: 1280" (scion_path_print()). nullptr prints nothing. */
void path_print(const Path *path);

/** Prints the interfaces of a path like "1-ff00:0:110 2>1 1-ff00:0:111", same output as the C library. */
void path_print_interfaces(std::span<const scion_path_interface> interfaces);

/**
 * The memory a path uses in bytes, for diagnostics: sizeof(Path) + raw_path.size() + (if there is metadata)
 * sizeof(PathMetadata) + ases/interfaces/latencies/bandwidths/geo/link_types/internal_hops: size() * sizeof(element),
 * geo address lengths and note lengths. With print_details the sizes of the parts are printed.
 */
[[nodiscard]] std::uint32_t path_byte_size(const Path &path, bool print_details);

} // namespace scion
