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

#include "data_plane/path_cache.hpp"

namespace scion {

PathCache::Entry *PathCache::find_entry(scion_ia dst_ia)
{
	for (Entry &entry : entries_) {
		if (entry.paths != nullptr && entry.dst_ia == dst_ia) {
			return &entry;
		}
	}

	return nullptr;
}

// An unused entry, or the least recently used one if all are used.
PathCache::Entry &PathCache::free_entry()
{
	Entry *oldest = &entries_[0];
	for (Entry &entry : entries_) {
		if (entry.paths == nullptr) {
			return entry;
		}
		if (entry.last_used < oldest->last_used) {
			oldest = &entry;
		}
	}

	return *oldest;
}

PathCollection *PathCache::get(scion_ia dst_ia)
{
	Entry *entry = find_entry(dst_ia);
	if (entry == nullptr) {
		return nullptr;
	}

	entry->last_used = ++clock_;
	return entry->paths.get();
}

PathCollection *PathCache::put(scion_ia dst_ia, std::unique_ptr<PathCollection> paths)
{
	Entry *entry = find_entry(dst_ia);
	if (entry == nullptr) {
		entry = &free_entry();
	}

	entry->dst_ia = dst_ia;
	entry->paths = std::move(paths);
	entry->last_used = ++clock_;
	return entry->paths.get();
}

void PathCache::clear()
{
	for (Entry &entry : entries_) {
		entry.paths.reset();
	}
}

} // namespace scion
