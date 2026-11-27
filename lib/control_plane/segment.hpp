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
#include <vector>

#include "common/path_segment.hpp"
#include "control_plane/network.hpp"
#include "control_plane/topology.hpp"
#include "error.hpp"
#include "scion/scion.h"

namespace scion {

/** The segment requests that are needed to get from a source AS to a destination AS (struct scion_split_segments). */
struct SplitSegments {
	bool has_up = false;
	scion_ia up_src = 0;
	scion_ia up_dst = 0;
	bool has_core = false;
	scion_ia core_src = 0;
	scion_ia core_dst = 0;
	bool has_down = false;
	scion_ia down_src = 0;
	scion_ia down_dst = 0;
};

/** The path segments that a lookup returned (struct scion_path_segment_list of csnet). */
struct PathSegmentList {
	std::vector<PathSegment> segments;
	SegmentType type = SegmentType::Unspecified;
};

/**
 * Splits the segment request from a source AS to a destination AS into an UP, a CORE and a DOWN segment request.
 * Depending on the case, not all segments are needed (a wildcard is the ISD-AS with AS number 0):
 *
 * (1) Same AS: nothing, the path is empty.
 * (2) Both core: [(src to dst, CORE)].
 * (3) Same ISD, only the source is core: [(src to dst_wildcard, CORE), (dst_wildcard to dst, DOWN)].
 * (4) Same ISD, only the destination is core: [(src to dst_wildcard, UP), (dst_wildcard to dst, CORE)].
 * (5) Same ISD, neither is core: [(src to src_wildcard, UP), (src_wildcard to dst_wildcard, CORE),
 *     (dst_wildcard to dst, DOWN)].
 * (6) Different ISDs, only the source is core: [(src to dst_wildcard, CORE), (dst_wildcard to dst, DOWN)].
 * (7) Different ISDs, only the destination is core: [(src to src_wildcard, UP), (src_wildcard to dst, CORE)].
 * (8) Different ISDs, neither is core: [(src to src_wildcard, UP), (src_wildcard to dst_wildcard, CORE),
 *     (dst_wildcard to dst, DOWN)].
 *
 * The wildcard ISD-AS used is ia_to_wildcard(ia) of the AS named in the case. The tests check each case.
 */
[[nodiscard]] Result<SplitSegments> split_segments(scion_ia src, bool src_is_core, scion_ia dst, bool dst_is_core);

/**
 * Looks up the path segments between two ASes at the control service of the network with a gRPC call
 * (cs_addr / cs_addr_len, path /proto.control_plane.v1.SegmentLookupService/Segments, see scion::rpc). No segment
 * in the response gives an empty list with SegmentType::Unspecified. If the network has TRCs, the segments whose AS
 * entries cannot be verified against them are left out; without TRCs they are used unverified, with a warning on
 * stderr the first time. Errors:
 * SCION_ERR_CONTROL_SERVICE_CONNECT_FAIL, SCION_ERR_CONTROL_SERVICE_REQUEST_FAIL (also if the server sent no gRPC
 * status), SCION_ERR_CONTROL_SERVICE_ERROR (gRPC status != 0), SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID.
 */
[[nodiscard]] Result<PathSegmentList> path_segments_lookup(const Network &network, scion_ia src, scion_ia dst);

/**
 * Finds out whether the destination AS is a core AS by a lookup of the segments from the wildcard of the source ISD to
 * the destination (see the comment in csnet's segment.c): different ISDs: dst is core if the lookup wildcard(src) ->
 * dst succeeds with segments; same ISD: dst is core if the segments are core segments or there are none.
 * The errors are the ones of path_segments_lookup(). The value is true if dst is a core AS.
 */
[[nodiscard]] Result<bool> dst_core_check(const Topology &topology, scion_ia src, scion_ia dst);

/**
 * The memory a segment list uses in bytes. Exactly: sizeof(PathSegmentList) + segments.size() * sizeof(PathSegment)
 * + for every segment: byte_size(segment) - sizeof(PathSegment).
 */
[[nodiscard]] std::size_t byte_size(const PathSegmentList &list) noexcept;

} // namespace scion
