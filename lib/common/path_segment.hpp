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
#include <vector>

#include "common/as_entry.hpp"

namespace scion {

/** The type of a path segment, the values are the ones of the control service protocol. */
enum class SegmentType : std::uint8_t {
	Unspecified = 0,
	Up = 1,
	Down = 2,
	Core = 3,
};

/** The information of a path segment (struct scion_segment_info of csnet). */
struct SegmentInfo {
	/** Unix time of the creation of the segment in seconds. */
	std::int64_t timestamp = 0;
	/**
	 * The segment ID. The control service protocol has 32 bits, the data plane only 16 bits: the value is cast down.
	 */
	std::uint16_t segment_id = 0;
};

/** A path segment (struct scion_path_segment of csnet). Value type, owns its AS entries. */
struct PathSegment {
	SegmentInfo info;
	std::vector<AsEntry> as_entries;
};

/**
 * The memory a path segment uses in bytes, for diagnostics and the tests. Exactly:
 * sizeof(PathSegment) + as_entries.size() * sizeof(AsEntry) + for every AS entry: byte_size(as_entry) - sizeof(AsEntry)
 * (the memory the entry owns beyond its own size).
 */
[[nodiscard]] std::size_t byte_size(const PathSegment &segment) noexcept;

} // namespace scion
