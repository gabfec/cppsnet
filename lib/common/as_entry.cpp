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

#include "common/as_entry.hpp"

namespace scion
{

namespace
{

// The memory the entries of a map take: the key and the value of every entry.
template <class Map> std::size_t map_bytes(const Map &map) noexcept
{
	return map.size() * (sizeof(typename Map::key_type) + sizeof(typename Map::mapped_type));
}

} // namespace

std::size_t byte_size(const AsEntry &as_entry) noexcept
{
	const StaticInfoExtension &info = as_entry.extensions.static_info;

	std::size_t size = sizeof(AsEntry);
	size += as_entry.peer_entries.size() * sizeof(PeerEntry);

	size += map_bytes(info.latency.intra);
	size += map_bytes(info.latency.inter);
	size += map_bytes(info.bandwidth.intra);
	size += map_bytes(info.bandwidth.inter);
	size += map_bytes(info.geo);
	size += map_bytes(info.link_type);
	size += map_bytes(info.internal_hops);

	for (const auto &entry : info.geo) {
		if (entry.second.address) {
			size += entry.second.address->size();
		}
	}
	if (info.note) {
		size += info.note->size();
	}

	return size;
}

} // namespace scion
