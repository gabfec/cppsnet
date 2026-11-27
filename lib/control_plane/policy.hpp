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

#include <cstdint>

#include "common/path_collection.hpp"

namespace scion {

// The path policies of the library, behind the policies of the C API (scion_policy_least_hops, ...) and of the C++ API.
// The sorts use util/sort.hpp, so paths that compare as equal end up in the same order as in csnet.

/** Sorts the paths by their number of hops, the fewest first. */
void policy_least_hops(PathCollection &paths);

/** Sorts the paths by their MTU, the highest first, then by their number of hops, the fewest first. */
void policy_highest_mtu(PathCollection &paths);

/**
 * Sorts the paths by the sum of their latencies, the lowest first, then by their number of hops. Paths with an unknown
 * latency come last.
 */
void policy_lowest_latency(PathCollection &paths);

/**
 * Sorts the paths by their lowest bandwidth, the highest first, then by their number of hops. Paths with an unknown
 * bandwidth come last.
 */
void policy_highest_bandwidth(PathCollection &paths);

/** Removes the paths with an MTU below min_mtu (paths without metadata have the MTU 0). */
void policy_min_mtu(PathCollection &paths, std::uint32_t min_mtu);

} // namespace scion
