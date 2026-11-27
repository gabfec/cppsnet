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

// Tests of the cache of the paths of unconnected sends, ported from tests/unit/data_plane/test_path_cache.c of csnet.

#include <memory>

#include "common/path_collection.hpp"
#include "data_plane/path_cache.hpp"
#include "testing.hpp"

using scion::PathCache;
using scion::PathCollection;

namespace {

std::unique_ptr<PathCollection> empty_collection()
{
	return std::make_unique<PathCollection>();
}

} // namespace

TEST_CASE("path_cache: path_cache_empty")
{
	PathCache cache;

	CHECK(cache.get(1) == nullptr);
}

TEST_CASE("path_cache: path_cache_put_and_get")
{
	PathCache cache;
	auto paths = empty_collection();
	PathCollection *expected = paths.get();

	CHECK(cache.put(1, std::move(paths)) == expected);

	CHECK(cache.get(1) == expected);
	CHECK(cache.get(2) == nullptr);
}

TEST_CASE("path_cache: path_cache_put_replaces_the_paths")
{
	PathCache cache;
	auto new_paths = empty_collection();
	PathCollection *expected = new_paths.get();

	cache.put(1, empty_collection());
	cache.put(1, std::move(new_paths));

	CHECK(cache.get(1) == expected);
}

TEST_CASE("path_cache: path_cache_evicts_the_least_recently_used")
{
	// Fill the cache with the destinations 1 to kSize, in this order of use
	PathCache cache;
	for (scion_ia ia = 1; ia <= PathCache::kSize; ia++) {
		cache.put(ia, empty_collection());
	}

	// Destination 1 is the least recently used. Getting it makes it the most recently used, so 2 becomes the least.
	CHECK(cache.get(1) != nullptr);

	// The cache is full, so adding one more destination evicts the least recently used one, 2
	cache.put(PathCache::kSize + 1, empty_collection());

	// Only destination 2 is gone, 1 is kept because it was used again
	CHECK(cache.get(1) != nullptr);
	CHECK(cache.get(2) == nullptr);
	for (scion_ia ia = 3; ia <= PathCache::kSize + 1; ia++) {
		CHECK(cache.get(ia) != nullptr);
	}
}

TEST_CASE("path_cache: path_cache_clear")
{
	PathCache cache;
	cache.put(1, empty_collection());

	cache.clear();

	CHECK(cache.get(1) == nullptr);
}
