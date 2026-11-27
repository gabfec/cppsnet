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

#include "common/path_segment.hpp"

namespace scion
{

std::size_t byte_size(const PathSegment &segment) noexcept
{
	std::size_t size = sizeof(PathSegment);
	size += segment.as_entries.size() * sizeof(AsEntry);
	for (const AsEntry &as_entry : segment.as_entries) {
		// What the entry owns beyond its own size
		size += byte_size(as_entry) - sizeof(AsEntry);
	}
	return size;
}

} // namespace scion
