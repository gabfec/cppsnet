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

// Tests of the path policies, ported from tests/unit/control_plane/test_policy.c of csnet.

#include "testing.hpp"

#include <cstdint>
#include <memory>
#include <vector>

#include <scion/scion_path.h>
#include <scion/scion_policy.h>

#include "common/path_collection.hpp"
#include "data_plane/path.hpp"

namespace
{

// A SCION path with interfaces_len interfaces (so interfaces_len / 2 + 1 hops) and no latency or bandwidth info.
scion::Path *add_path(scion::PathCollection &collection, std::size_t interfaces_len, std::uint32_t mtu)
{
	auto path = std::make_unique<scion::Path>();
	path->path_type = scion::PathType::Scion;
	path->metadata = std::make_unique<scion::PathMetadata>();
	path->metadata->interfaces.resize(interfaces_len);
	path->metadata->mtu = mtu;
	scion::Path *raw = path.get();
	collection.paths.push_back(std::move(path));
	return raw;
}

// One entry per hop between consecutive interfaces. -1 marks the latency as unset.
void set_latencies(scion::Path *path, const std::vector<long> &microseconds)
{
	const std::size_t len = path->metadata->interfaces.size() - 1;
	path->metadata->latencies.assign(len, timeval{});
	for (std::size_t i = 0; i < len; i++) {
		path->metadata->latencies[i].tv_sec = 0;
		path->metadata->latencies[i].tv_usec = microseconds[i];
	}
}

// One entry per hop between consecutive interfaces. 0 marks the bandwidth as unset.
void set_bandwidths(scion::Path *path, const std::vector<std::uint64_t> &bandwidths)
{
	const std::size_t len = path->metadata->interfaces.size() - 1;
	path->metadata->bandwidths.assign(bandwidths.begin(), bandwidths.begin() + static_cast<std::ptrdiff_t>(len));
}

void assert_order(scion::PathCollection &collection, const std::vector<scion::Path *> &expected)
{
	REQUIRE(scion_path_collection_size(&collection) == expected.size());
	for (std::size_t i = 0; i < expected.size(); i++) {
		CHECK(collection.paths[i].get() == expected[i]);
	}
}

} // namespace

TEST_CASE("policy: least_hops")
{
	scion::PathCollection collection;
	scion::Path *four_hops = add_path(collection, 6, 1280);
	scion::Path *two_hops = add_path(collection, 2, 1280);
	scion::Path *three_hops = add_path(collection, 4, 1280);

	scion_policy_least_hops.fn(&collection, scion_policy_least_hops.ctx);

	assert_order(collection, { two_hops, three_hops, four_hops });
}

TEST_CASE("policy: highest_mtu")
{
	scion::PathCollection collection;
	scion::Path *low = add_path(collection, 2, 1280);
	scion::Path *high = add_path(collection, 2, 1500);
	scion::Path *mid = add_path(collection, 2, 1400);

	scion_policy_highest_mtu.fn(&collection, scion_policy_highest_mtu.ctx);

	assert_order(collection, { high, mid, low });
}

TEST_CASE("policy: highest_mtu_tie_prefers_fewer_hops")
{
	scion::PathCollection collection;
	scion::Path *three_hops = add_path(collection, 4, 1400);
	scion::Path *two_hops = add_path(collection, 2, 1400);

	scion_policy_highest_mtu.fn(&collection, scion_policy_highest_mtu.ctx);

	assert_order(collection, { two_hops, three_hops });
}

// Paths with a fully known latency come first, lowest total first. The rest follow, fewest hops first.
TEST_CASE("policy: lowest_latency")
{
	scion::PathCollection collection;

	scion::Path *slow = add_path(collection, 4, 1400);
	set_latencies(slow, { 10000, 10000, 10000 });

	scion::Path *fast = add_path(collection, 4, 1400);
	set_latencies(fast, { 2000, 2000, 2000 });

	scion::Path *partially_known = add_path(collection, 4, 1400);
	set_latencies(partially_known, { 5000, -1, 5000 });

	scion::Path *no_latencies = add_path(collection, 2, 1400);

	scion_policy_lowest_latency.fn(&collection, scion_policy_lowest_latency.ctx);

	assert_order(collection, { fast, slow, no_latencies, partially_known });
}

// Paths with a fully known bandwidth come first, highest bottleneck first. The rest follow, fewest hops first.
TEST_CASE("policy: highest_bandwidth")
{
	scion::PathCollection collection;

	scion::Path *bottleneck = add_path(collection, 4, 1400);
	set_bandwidths(bottleneck, { 1000, 500, 1000 });

	scion::Path *wide = add_path(collection, 4, 1400);
	set_bandwidths(wide, { 2000, 2000, 2000 });

	scion::Path *partially_known = add_path(collection, 4, 1400);
	set_bandwidths(partially_known, { 800, 0, 800 });

	scion::Path *no_bandwidths = add_path(collection, 2, 1400);

	scion_policy_highest_bandwidth.fn(&collection, scion_policy_highest_bandwidth.ctx);

	assert_order(collection, { wide, bottleneck, no_bandwidths, partially_known });
}

TEST_CASE("policy: min_mtu")
{
	scion::PathCollection collection;
	add_path(collection, 2, 1280);
	scion::Path *high = add_path(collection, 2, 1500);
	scion::Path *exact = add_path(collection, 2, 1400);

	std::uint32_t min_mtu = 1400;
	struct scion_policy policy = scion_policy_min_mtu(&min_mtu);
	policy.fn(&collection, policy.ctx);

	assert_order(collection, { high, exact });
}

// C++ only: the policies of a collection without paths do nothing.
TEST_CASE("policy: empty_collection")
{
	scion::PathCollection collection;
	std::uint32_t min_mtu = 1400;
	struct scion_policy policy = scion_policy_min_mtu(&min_mtu);

	scion_policy_least_hops.fn(&collection, scion_policy_least_hops.ctx);
	scion_policy_highest_mtu.fn(&collection, scion_policy_highest_mtu.ctx);
	scion_policy_lowest_latency.fn(&collection, scion_policy_lowest_latency.ctx);
	scion_policy_highest_bandwidth.fn(&collection, scion_policy_highest_bandwidth.ctx);
	policy.fn(&collection, policy.ctx);

	CHECK(scion_path_collection_size(&collection) == 0);
}

// C++ only: paths with equal keys end up in the order of the merge sort of csnet (the path of the right half of a tie
// is placed first), so the order of equal paths is the one of the C library.
TEST_CASE("policy: ties_keep_the_order_of_csnet")
{
	scion::PathCollection collection;
	scion::Path *a = add_path(collection, 2, 1280);
	scion::Path *b = add_path(collection, 2, 1280);
	scion::Path *c = add_path(collection, 2, 1280);

	scion_policy_least_hops.fn(&collection, scion_policy_least_hops.ctx);

	// Split into [a, b] and [c], [a, b] into [a] and [b]: [a] and [b] merge to [b, a], and with [c] to [c, b, a].
	assert_order(collection, { c, b, a });
}

// C++ only: a path without metadata has the MTU 0, an empty path is dropped by a minimum MTU and sorted last.
TEST_CASE("policy: path_without_metadata")
{
	scion::PathCollection collection;
	auto empty_path = std::make_unique<scion::Path>();
	scion::Path *empty = empty_path.get();
	collection.paths.push_back(std::move(empty_path));
	scion::Path *normal = add_path(collection, 2, 1280);

	scion_policy_highest_mtu.fn(&collection, scion_policy_highest_mtu.ctx);
	assert_order(collection, { normal, empty });

	std::uint32_t min_mtu = 1;
	struct scion_policy policy = scion_policy_min_mtu(&min_mtu);
	policy.fn(&collection, policy.ctx);
	assert_order(collection, { normal });
}
