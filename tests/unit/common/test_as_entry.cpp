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

#include <cstdint>
#include <string>

#include "common/as_entry.hpp"
#include "common/path_segment.hpp"
#include "testing.hpp"

using namespace scion;

// csnet has no tests for these functions: byte_size is new in the C++ library, the formulas are the ones of the
// documentation of the functions.

TEST_CASE("as_entry: byte_size_empty")
{
	const AsEntry as_entry;
	CHECK(byte_size(as_entry) == sizeof(AsEntry));
}

TEST_CASE("as_entry: byte_size")
{
	AsEntry as_entry;
	as_entry.peer_entries.resize(3);

	StaticInfoExtension &info = as_entry.extensions.static_info;
	info.latency.intra[1] = timeval{ 1, 2 };
	info.latency.intra[2] = timeval{ 3, 4 };
	info.latency.inter[1] = timeval{ 5, 6 };
	info.bandwidth.intra[1] = 100;
	info.bandwidth.inter[1] = 200;
	info.bandwidth.inter[2] = 300;
	info.geo[1].address = "Zurich";
	info.geo[2].address = std::nullopt;
	info.link_type[1] = SCION_LINK_TYPE_DIRECT;
	info.internal_hops[1] = 4;
	info.note = "a note";

	std::size_t expected = sizeof(AsEntry) + 3 * sizeof(PeerEntry);
	expected += 2 * (sizeof(std::uint64_t) + sizeof(timeval)); // latency.intra
	expected += 1 * (sizeof(std::uint64_t) + sizeof(timeval)); // latency.inter
	expected += 1 * (sizeof(std::uint64_t) + sizeof(std::uint64_t)); // bandwidth.intra
	expected += 2 * (sizeof(std::uint64_t) + sizeof(std::uint64_t)); // bandwidth.inter
	expected += 2 * (sizeof(std::uint64_t) + sizeof(GeoCoordinates)); // geo
	expected += 1 * (sizeof(std::uint64_t) + sizeof(scion_link_type)); // link_type
	expected += 1 * (sizeof(std::uint64_t) + sizeof(std::uint32_t)); // internal_hops
	expected += std::string("Zurich").size() + std::string("a note").size();

	CHECK(byte_size(as_entry) == expected);
}

TEST_CASE("path_segment: byte_size")
{
	PathSegment segment;
	CHECK(byte_size(segment) == sizeof(PathSegment));

	segment.as_entries.resize(2);
	segment.as_entries[1].peer_entries.resize(2);
	segment.as_entries[0].extensions.static_info.note = "xyz";

	std::size_t expected = sizeof(PathSegment) + 2 * sizeof(AsEntry);
	expected += 2 * sizeof(PeerEntry) + 3;
	CHECK(byte_size(segment) == expected);
}
