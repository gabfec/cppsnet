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

// Tests of the C++ API (scion/scion.hpp): paths, path collections and path policies.

#include "testing.hpp"

#include <cstdint>
#include <memory>
#include <optional>
#include <utility>
#include <vector>

#include <scion/scion.hpp>

#include "api/access.hpp"
#include "common/path_collection.hpp"
#include "data_plane/path.hpp"

namespace api = scion::api;

namespace
{

// A SCION path with interfaces_len interfaces (so interfaces_len / 2 + 1 hops), the MTU and no other metadata.
void add_path(scion::PathCollection &collection, std::size_t interfaces_len, std::uint32_t mtu)
{
	auto path = std::make_unique<scion::Path>();
	path->path_type = scion::PathType::Scion;
	path->src = parse_ia("1-ff00:0:110");
	path->dst = parse_ia("1-ff00:0:111");
	path->metadata = std::make_unique<scion::PathMetadata>();
	path->metadata->interfaces.resize(interfaces_len);
	for (std::size_t i = 0; i < interfaces_len; i++) {
		path->metadata->interfaces[i] = { .id = i + 1, .ia = parse_ia("1-ff00:0:110") };
	}
	path->metadata->ases.assign(interfaces_len / 2 + 1, parse_ia("1-ff00:0:110"));
	path->metadata->mtu = mtu;
	path->metadata->expiry = 1800000000;
	collection.paths.push_back(std::move(path));
}

// A collection of the API that owns the paths: (interfaces, MTU) per path.
api::PathCollection make_collection(const std::vector<std::pair<std::size_t, std::uint32_t>> &paths)
{
	auto collection = std::make_unique<scion::PathCollection>();
	for (const auto &[interfaces_len, mtu] : paths) {
		add_path(*collection, interfaces_len, mtu);
	}
	return api::detail::Access::own(collection.release());
}

std::vector<std::uint32_t> mtus(const api::PathCollection &paths)
{
	std::vector<std::uint32_t> result;
	for (const api::PathView path : paths) {
		result.push_back(path.mtu());
	}
	return result;
}

} // namespace

TEST_CASE("api: path_view")
{
	api::PathCollection paths = make_collection({ { 4, 1400 } });
	REQUIRE(paths.size() == 1);
	const api::PathView path = paths[0];

	CHECK_FALSE(path.is_empty());
	CHECK(path.has_metadata());
	CHECK(path.hop_count() == 3);
	CHECK(path.mtu() == 1400);
	CHECK(path.expiry().time_since_epoch() == std::chrono::seconds(1800000000));
	CHECK(path.source() == *api::Ia::parse("1-ff00:0:110"));
	CHECK(path.destination() == *api::Ia::parse("1-ff00:0:111"));
	CHECK(path.ases().size() == 3);
	REQUIRE(path.interfaces().size() == 4);
	CHECK(path.interfaces()[3] == api::PathInterface{ .id = 4, .ia = *api::Ia::parse("1-ff00:0:110") });
	CHECK_FALSE(path.is_down());
	CHECK(path == paths[0]);
	CHECK(*paths.front() == path);
}

TEST_CASE("api: path_collection_access")
{
	api::PathCollection paths = make_collection({ { 2, 1280 }, { 4, 1400 }, { 6, 1500 } });
	CHECK(paths.size() == 3);
	CHECK_FALSE(paths.empty());
	CHECK(mtus(paths) == std::vector<std::uint32_t>{ 1280, 1400, 1500 });

	auto found = paths.find([](api::PathView path) { return path.hop_count() == 3; });
	REQUIRE(found.has_value());
	CHECK(found->mtu() == 1400);
	CHECK_FALSE(paths.find([](api::PathView path) { return path.mtu() == 9000; }).has_value());

	std::optional<api::Path> first = paths.pop_front();
	REQUIRE(first.has_value());
	CHECK(first->view().mtu() == 1280);
	CHECK(mtus(paths) == std::vector<std::uint32_t>{ 1400, 1500 });

	// A moved collection owns the paths, the moved-from one is empty
	api::PathCollection moved = std::move(paths);
	CHECK(moved.size() == 2);
	CHECK(paths.empty());
	CHECK_FALSE(paths.front().has_value());
	CHECK_FALSE(paths.pop_front().has_value());
}

TEST_CASE("api: path_collection_filter_and_sort")
{
	api::PathCollection paths = make_collection({ { 2, 1280 }, { 4, 1500 }, { 6, 1400 }, { 2, 1500 } });

	paths.sort([](api::PathView a, api::PathView b) { return a.mtu() > b.mtu(); });
	CHECK(mtus(paths) == std::vector<std::uint32_t>{ 1500, 1500, 1400, 1280 });
	// Paths that are equal end up in the order of the sort of the C API: the later one first
	CHECK(paths[0].hop_count() == 2);
	CHECK(paths[1].hop_count() == 3);

	paths.filter([](api::PathView path) { return path.mtu() >= 1400; });
	CHECK(mtus(paths) == std::vector<std::uint32_t>{ 1500, 1500, 1400 });

	// The predicate sees the paths from the last to the first, as in the C API
	std::vector<std::uint32_t> seen;
	paths.filter([&seen](api::PathView path) {
		seen.push_back(path.mtu());
		return true;
	});
	CHECK(seen == std::vector<std::uint32_t>{ 1400, 1500, 1500 });
}

TEST_CASE("api: policies")
{
	api::PathCollection paths = make_collection({ { 6, 1400 }, { 2, 1280 }, { 4, 1500 } });

	api::policy::least_hops()(paths);
	CHECK(mtus(paths) == std::vector<std::uint32_t>{ 1280, 1500, 1400 });

	api::policy::highest_mtu()(paths);
	CHECK(mtus(paths) == std::vector<std::uint32_t>{ 1500, 1400, 1280 });

	// Without latency and bandwidth information, the paths are sorted by their number of hops
	api::policy::lowest_latency()(paths);
	CHECK(mtus(paths) == std::vector<std::uint32_t>{ 1280, 1500, 1400 });
	api::policy::highest_bandwidth()(paths);
	CHECK(mtus(paths) == std::vector<std::uint32_t>{ 1280, 1500, 1400 });

	api::policy::min_mtu(1400)(paths);
	CHECK(mtus(paths) == std::vector<std::uint32_t>{ 1500, 1400 });
}

TEST_CASE("api: path_create_and_reverse")
{
	auto path = api::Path::create();
	REQUIRE(path.has_value());
	CHECK(path->view().is_empty());
	CHECK(path->view().hop_count() == 0);
	CHECK(path->reverse().has_value());

	// A path without hops has no router alert
	CHECK(path->set_router_alert(0).error() == api::Error::PathTypeInvalid);

	// A path converts to a view of it
	const api::PathView view = *path;
	CHECK(view == path->view());
}
