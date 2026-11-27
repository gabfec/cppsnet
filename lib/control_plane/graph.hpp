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

#include <memory>
#include <span>
#include <vector>

#include "common/path_segment.hpp"
#include "control_plane/topology.hpp"
#include "data_plane/path.hpp"
#include "error.hpp"
#include "scion/scion.h"

namespace scion {

/**
 * Builds the available paths between two ASes from the available segments: builds the directed multigraph of the
 * segments, finds the path solutions (up/core/down combinations, shortcuts and peering links), sorts them, converts
 * them to paths with raw path, metadata (path_metadata_collect()), next hop underlay (topology_next_underlay_hop()),
 * weight and removes duplicates and paths with loops.
 *
 * @param src The source IA.
 * @param dst The destination IA.
 * @param topology The local topology.
 * @param ups The available UP segments.
 * @param cores The available CORE segments.
 * @param downs The available DOWN segments.
 * @param[in,out] paths The paths found are appended.
 * @param opt The path fetching options: 0 or SCION_FETCH_OPT_DEBUG.
 * @return kOk, or a negative error code.
 */
[[nodiscard]] Error build_paths(scion_ia src, scion_ia dst, const Topology &topology,
	std::span<const PathSegment> ups, std::span<const PathSegment> cores, std::span<const PathSegment> downs,
	std::vector<std::unique_ptr<Path>> &paths, unsigned int opt);

} // namespace scion
