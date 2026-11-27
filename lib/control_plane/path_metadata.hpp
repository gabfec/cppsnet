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

#include <cmath>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <sys/time.h>
#include <vector>

#include "common/as_entry.hpp"
#include "common/isd_as.hpp"
#include "scion/scion.h"

// The checks for the unknown values of the metadata, which csnet moved out of the public API (scion_path.h).

/** Returns true if the latency is unknown. */
#define SCION_PATH_METADATA_LATENCY_IS_UNSET(latency) ((latency).tv_sec == 0 && (latency).tv_usec == -1)
/** Returns true if the bandwidth is unknown. */
#define SCION_PATH_METADATA_BANDWIDTH_IS_UNSET(bandwidth) ((bandwidth) == 0)
/** Returns true if the geographical location is unknown. */
#define SCION_PATH_METADATA_GEO_IS_UNSET(geo) \
	(std::isnan((geo).latitude) && std::isnan((geo).longitude) && (geo).address == NULL)
/** Returns true if the number of internal hops is unknown. */
#define SCION_PATH_METADATA_INTERNAL_HOPS_IS_UNSET(internal_hops) ((internal_hops) == 0)
#include "scion/scion_path.h"

namespace scion {

/**
 * The metadata of a path (struct scion_path_metadata of the C API, with the arrays owned by std::vectors).
 *
 * The arrays have these lengths, with n = interfaces.size() (always even and > 0 for metadata that was collected):
 * ases: n / 2 + 1, latencies: n - 1, bandwidths: n - 1, geo: n, link_types: n / 2, internal_hops: (n - 2) / 2,
 * notes: ases.size(). Values that are not known hold the "unset" values of the C API: latencies { 0, -1 },
 * bandwidths 0, geo { NAN, NAN, no address }, link_types SCION_LINK_TYPE_UNSPECIFIED, internal_hops 0. A note is
 * the empty string if the AS has none.
 *
 * The C API hands out a pointer to a struct scion_path_metadata: c_view() builds it on first use and caches it. It
 * points into the vectors of this object, so it is valid until the object is changed or destroyed. Code that changes
 * the vectors after c_view() was called must call invalidate_view() (the pointer handed out before is then dangling).
 */
class PathMetadata {
public:
	std::vector<scion_ia> ases;
	std::vector<scion_path_interface> interfaces;
	std::uint32_t mtu = 0;
	/** The expiry time as a Unix timestamp in seconds. */
	std::int64_t expiry = 0;
	std::vector<timeval> latencies;
	std::vector<std::uint64_t> bandwidths;
	std::vector<GeoCoordinates> geo;
	std::vector<scion_link_type> link_types;
	std::vector<std::uint32_t> internal_hops;
	std::vector<std::string> notes;

	PathMetadata() = default;
	PathMetadata(PathMetadata &&) noexcept = default;
	PathMetadata &operator=(PathMetadata &&) noexcept = default;
	/** Copies the data, the copy builds its own view. */
	PathMetadata(const PathMetadata &other);
	PathMetadata &operator=(const PathMetadata &other);
	~PathMetadata() = default;

	/** The C view of the metadata, never nullptr. Implemented in control_plane/path_metadata.cpp. */
	[[nodiscard]] const scion_path_metadata *c_view() const;

	/** Drops the cached C view. Call after changing the vectors if c_view() may have been called before. */
	void invalidate_view() noexcept { view_.reset(); }

private:
	struct View {
		scion_path_metadata meta{};
		std::vector<scion_geo_coordinates> geo;
		std::vector<char *> notes;
	};
	mutable std::unique_ptr<View> view_;
};

/**
 * Collects the metadata of a path, a modified version of the algorithm of the Go implementation
 * (private/path/combinator/staticinfo_accumulator.go).
 * @param[in] interfaces The interfaces of the path, in pairs of the interface the path leaves an AS at and the
 * interface it enters the next AS at. Must not be empty and have an even size.
 * @param[in] as_entries The AS entries of the path segments. Their static info provides the latencies, bandwidths,
 * geographical coordinates, link types, internal hops and notes. Pointers, because a path takes entries from several
 * segments and may use an entry of one segment twice; the entries must outlive the call only.
 * @param[in] mtu The MTU of the path.
 * @param[in] expiry The expiry time of the path as a Unix timestamp in seconds.
 * @return The path metadata.
 */
[[nodiscard]] PathMetadata path_metadata_collect(std::span<const scion_path_interface> interfaces,
	std::span<const AsEntry *const> as_entries, std::uint32_t mtu, std::int64_t expiry);

/** Prints path metadata to stdout. A null pointer prints "No metadata available". Same output as the C library. */
void path_metadata_print(const PathMetadata *path_meta);

} // namespace scion
