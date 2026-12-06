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
#include <span>
#include <vector>

#include "common/path_segment.hpp"
#include "control_plane/network.hpp"
#include "error.hpp"
#include "scion/scion.h"

// A path segment of the protobuf messages of the control plane
struct Proto__ControlPlane__V1__PathSegment;

namespace scion {

/** The path segments that a lookup returned (struct scion_path_segment_list of csnet). */
struct PathSegmentList {
	std::vector<PathSegment> segments;
	SegmentType type = SegmentType::Unspecified;
};

/**
 * Converts the path segments of a response of the control plane into a list (of SegmentType::Unspecified, the caller
 * sets the type). If the network has TRCs, the segments whose AS entries cannot be verified against them are left out,
 * each with a message on stderr; without TRCs they are used unverified, with a warning on stderr the first time. A
 * malformed segment is left out silently. Fails only with SCION_ERR_MEM_ALLOC_FAIL.
 */
[[nodiscard]] Result<PathSegmentList> path_segments_from_protobuf(
	const Network &network, std::span<Proto__ControlPlane__V1__PathSegment *const> pb_segments);

/**
 * The memory a segment list uses in bytes. Exactly: sizeof(PathSegmentList) + segments.size() * sizeof(PathSegment)
 * + for every segment: byte_size(segment) - sizeof(PathSegment).
 */
[[nodiscard]] std::size_t byte_size(const PathSegmentList &list) noexcept;

} // namespace scion
