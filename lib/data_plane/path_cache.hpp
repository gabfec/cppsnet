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

#include "common/isd_as.hpp"
#include "common/path_collection.hpp"

namespace scion {

/**
 * The paths to the destinations that a socket sends to without being connected to them, so they are not fetched for
 * every packet (struct scion_path_cache of csnet). When the cache is full, the least recently used destination is
 * evicted. A default constructed cache is empty.
 */
class PathCache {
public:
	static constexpr std::size_t kSize = 8;

	/** Gets the paths to a destination, nullptr if they are not in the cache. */
	[[nodiscard]] PathCollection *get(scion_ia dst_ia);

	/** Adds the paths to a destination, which replace the paths that the destination had. Returns them. */
	PathCollection *put(scion_ia dst_ia, std::unique_ptr<PathCollection> paths);

	/** Frees all the paths of the cache, which is then empty. */
	void clear();

private:
	struct Entry {
		scion_ia dst_ia = 0;
		// nullptr if the entry is not used
		std::unique_ptr<PathCollection> paths;
		std::uint64_t last_used = 0;
	};

	Entry *find_entry(scion_ia dst_ia);
	Entry &free_entry();

	std::array<Entry, kSize> entries_;
	std::uint64_t clock_ = 0;
};

} // namespace scion
