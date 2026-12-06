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

#include <cstddef>

#include "common/path_segment.hpp"
#include "control_plane/segment.hpp"
#include "testing.hpp"

// A segment list owns its segments, the destructor releases them (the C test frees a list explicitly).
TEST_CASE("segment: free_pathseglist_internal")
{
	scion::PathSegmentList list;
	list.segments.resize(2);
	list.segments[0].as_entries.resize(3);
	list.segments[1].as_entries.resize(1);
}

TEST_CASE("segment: pathsegment_list_byte_size")
{
	scion::PathSegmentList list;
	list.segments.resize(2);

	std::size_t expected = sizeof(list) + list.segments.size() * sizeof(scion::PathSegment);
	CHECK(scion::byte_size(list) == expected);

	// The AS entries of a segment add to the size
	list.segments[0].as_entries.resize(2);
	expected += scion::byte_size(list.segments[0]) - sizeof(scion::PathSegment);
	CHECK(scion::byte_size(list) == expected);
}
