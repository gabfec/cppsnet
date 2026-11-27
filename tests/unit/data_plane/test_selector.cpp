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
#include <memory>
#include <vector>

#include "common/path_collection.hpp"
#include "data_plane/path.hpp"
#include "data_plane/selector.hpp"
#include "scion/scion.h"
#include "scion/scion_path.h"
#include "scion/scion_selector.h"
#include "testing.hpp"

namespace {

struct Hop {
	scion_ia ia;
	scion_ifid id;
};

// The interfaces of the paths, each hop with its AS. The paths from AS 1 to AS 3 pass through AS 2, 4 and 5.
const std::vector<Hop> via_2 = { { 1, 1 }, { 2, 1 }, { 2, 2 }, { 3, 1 } };
const std::vector<Hop> via_2_other_interface = { { 1, 4 }, { 2, 1 }, { 2, 3 }, { 3, 4 } };
const std::vector<Hop> via_4 = { { 1, 2 }, { 4, 1 }, { 4, 2 }, { 3, 2 } };
const std::vector<Hop> via_5 = { { 1, 3 }, { 5, 1 }, { 5, 2 }, { 3, 3 } };

std::unique_ptr<scion::Path> make_path(const std::vector<Hop> &hops)
{
	auto path = std::make_unique<scion::Path>();
	path->path_type = scion::PathType::Scion;
	path->metadata = std::make_unique<scion::PathMetadata>();
	for (const Hop &hop : hops) {
		scion_path_interface interface{};
		interface.ia = hop.ia;
		interface.id = hop.id;
		path->metadata->interfaces.push_back(interface);
	}
	return path;
}

// The collections of a test, which own their paths.
struct SelectorFixture {
	std::vector<std::unique_ptr<scion::PathCollection>> collections;

	// A collection of paths, in the order of the arguments. paths receives pointers to the paths.
	scion::PathCollection *make_collection(std::vector<scion::Path *> &paths, const std::vector<const std::vector<Hop> *> &hops)
	{
		REQUIRE(collections.size() < 3);
		collections.push_back(std::make_unique<scion::PathCollection>());
		scion::PathCollection *collection = collections.back().get();

		for (const std::vector<Hop> *h : hops) {
			collection->paths.push_back(make_path(*h));
			paths.push_back(collection->paths.back().get());
		}
		return collection;
	}

	// The paths via AS 2, 4 and 5, in this order.
	scion::PathCollection *make_three_paths(std::vector<scion::Path *> &paths)
	{
		return make_collection(paths, { &via_2, &via_4, &via_5 });
	}
};

scion::Path *select_path(scion::PathCollection *paths, const scion::Path *current)
{
	const scion_selector &selector = scion::default_selector();
	return selector.fn(paths, current, selector.ctx);
}

void report_external_interface_down(scion::PathCollection *paths, scion_ia ia, scion_ifid interface)
{
	scion_scmp_error error{};
	error.type = SCION_SCMP_TYPE_EXTERNAL_INTERFACE_DOWN;
	error.info.external_interface_down.ia = ia;
	error.info.external_interface_down.interface = interface;
	scion::path_collection_mark_down(*paths, error);
}

TEST_CASE_FIXTURE(SelectorFixture, "selector: selector_without_paths")
{
	collections.push_back(std::make_unique<scion::PathCollection>());

	CHECK(select_path(collections[0].get(), nullptr) == nullptr);
}

TEST_CASE_FIXTURE(SelectorFixture, "selector: selector_uses_the_first_path")
{
	std::vector<scion::Path *> paths;
	scion::PathCollection *collection = make_three_paths(paths);

	CHECK(select_path(collection, nullptr) == paths[0]);
}

TEST_CASE_FIXTURE(SelectorFixture, "selector: selector_keeps_the_current_path")
{
	std::vector<scion::Path *> paths;
	scion::PathCollection *collection = make_three_paths(paths);

	CHECK(select_path(collection, paths[1]) == paths[1]);
	CHECK(select_path(collection, paths[2]) == paths[2]);
}

TEST_CASE_FIXTURE(SelectorFixture, "selector: selector_switches_if_current_down")
{
	std::vector<scion::Path *> paths;
	scion::PathCollection *collection = make_three_paths(paths);

	report_external_interface_down(collection, 2, 2);
	scion::Path *chosen = select_path(collection, paths[0]);
	CHECK(chosen == paths[1]);

	report_external_interface_down(collection, 4, 1);
	CHECK(select_path(collection, chosen) == paths[2]);
}

TEST_CASE_FIXTURE(SelectorFixture, "selector: selector_ignores_errors_of_other_paths")
{
	std::vector<scion::Path *> paths;
	scion::PathCollection *collection = make_three_paths(paths);

	// Not a path of the collection, and the wrong AS for the interface
	report_external_interface_down(collection, 7, 1);
	report_external_interface_down(collection, 3, 12);
	// A path that is not in use
	report_external_interface_down(collection, 4, 1);
	CHECK(select_path(collection, paths[0]) == paths[0]);

	// The path that is down is skipped for a new choice
	report_external_interface_down(collection, 2, 1);
	CHECK(select_path(collection, paths[0]) == paths[2]);
	CHECK(select_path(collection, nullptr) == paths[2]);
}

TEST_CASE_FIXTURE(SelectorFixture, "selector: selector_oldest_down_if_all_down")
{
	std::vector<scion::Path *> paths;
	scion::PathCollection *collection = make_three_paths(paths);

	report_external_interface_down(collection, 4, 1);
	report_external_interface_down(collection, 5, 1);
	report_external_interface_down(collection, 2, 1);

	// The clock can be too coarse to tell the errors apart, so set when each path went down
	paths[1]->down_since = 100;
	paths[2]->down_since = 200;
	paths[0]->down_since = 300;
	CHECK(select_path(collection, paths[0]) == paths[1]);

	// An error that affects a path again does not change when it went down
	report_external_interface_down(collection, 4, 1);
	CHECK(select_path(collection, paths[0]) == paths[1]);
}

TEST_CASE_FIXTURE(SelectorFixture, "selector: selector_internal_connectivity_down")
{
	std::vector<scion::Path *> paths;
	scion::PathCollection *collection = make_three_paths(paths);

	scion_scmp_error error{};
	error.type = SCION_SCMP_TYPE_INTERNAL_CONNECTIVITY_DOWN;
	error.info.internal_connectivity_down.ia = 2;
	error.info.internal_connectivity_down.ingress_interface = 1;
	error.info.internal_connectivity_down.egress_interface = 2;
	scion::path_collection_mark_down(*collection, error);

	CHECK(scion_path_is_down(paths[0]));
	CHECK_FALSE(scion_path_is_down(paths[1]));
	CHECK(select_path(collection, paths[0]) == paths[1]);
}

TEST_CASE_FIXTURE(SelectorFixture, "selector: path_is_affected_by_scmp_error")
{
	std::vector<scion::Path *> paths;
	make_three_paths(paths);
	collections[0]->paths.push_back(make_path(via_2_other_interface));
	const scion::Path *other_interface = collections[0]->paths.back().get();

	scion_scmp_error external{};
	external.type = SCION_SCMP_TYPE_EXTERNAL_INTERFACE_DOWN;
	external.info.external_interface_down.ia = 2;
	external.info.external_interface_down.interface = 1;
	CHECK(scion::path_is_affected_by_scmp_error(*paths[0], external));
	CHECK(scion::path_is_affected_by_scmp_error(*other_interface, external));
	CHECK_FALSE(scion::path_is_affected_by_scmp_error(*paths[1], external));

	// The interface 2 belongs to another AS on the other paths
	external.info.external_interface_down.ia = 4;
	external.info.external_interface_down.interface = 2;
	CHECK_FALSE(scion::path_is_affected_by_scmp_error(*paths[0], external));
	CHECK(scion::path_is_affected_by_scmp_error(*paths[1], external));

	// The path has to pass through the AS between both interfaces, in any direction
	scion_scmp_error internal{};
	internal.type = SCION_SCMP_TYPE_INTERNAL_CONNECTIVITY_DOWN;
	internal.info.internal_connectivity_down.ia = 2;
	internal.info.internal_connectivity_down.ingress_interface = 1;
	internal.info.internal_connectivity_down.egress_interface = 2;
	CHECK(scion::path_is_affected_by_scmp_error(*paths[0], internal));
	CHECK_FALSE(scion::path_is_affected_by_scmp_error(*other_interface, internal));
	internal.info.internal_connectivity_down.ingress_interface = 2;
	internal.info.internal_connectivity_down.egress_interface = 1;
	CHECK(scion::path_is_affected_by_scmp_error(*paths[0], internal));
	internal.info.internal_connectivity_down.ingress_interface = 2;
	internal.info.internal_connectivity_down.egress_interface = 3;
	CHECK_FALSE(scion::path_is_affected_by_scmp_error(*paths[0], internal));
}

TEST_CASE_FIXTURE(SelectorFixture, "selector: path_is_not_affected_by_other_errors")
{
	std::vector<scion::Path *> paths;
	make_three_paths(paths);

	scion_scmp_error error{};
	error.type = SCION_SCMP_TYPE_DESTINATION_UNREACHABLE;
	CHECK_FALSE(scion::path_is_affected_by_scmp_error(*paths[0], error));

	// A path without metadata, like the empty path
	scion::Path empty;
	empty.path_type = scion::PathType::Empty;
	error.type = SCION_SCMP_TYPE_EXTERNAL_INTERFACE_DOWN;
	CHECK_FALSE(scion::path_is_affected_by_scmp_error(empty, error));
}

TEST_CASE_FIXTURE(SelectorFixture, "selector: carry_over_keeps_marks_and_current")
{
	std::vector<scion::Path *> paths;
	scion::PathCollection *old_paths = make_three_paths(paths);
	report_external_interface_down(old_paths, 2, 1);

	// The same paths in another order, as new path objects
	std::vector<scion::Path *> refreshed;
	scion::PathCollection *new_paths = make_collection(refreshed, { &via_5, &via_4, &via_2 });

	CHECK(scion::path_collection_carry_over(*new_paths, old_paths, paths[1]) == refreshed[1]);
	CHECK_FALSE(scion_path_is_down(refreshed[0]));
	CHECK_FALSE(scion_path_is_down(refreshed[1]));
	CHECK(scion_path_is_down(refreshed[2]));
	CHECK(refreshed[2]->down_since == paths[0]->down_since);
}

TEST_CASE_FIXTURE(SelectorFixture, "selector: carry_over_without_the_current_path")
{
	std::vector<scion::Path *> paths;
	scion::PathCollection *old_paths = make_three_paths(paths);

	// The path in use is not part of the new paths
	std::vector<scion::Path *> refreshed;
	scion::PathCollection *new_paths = make_collection(refreshed, { &via_2, &via_5 });

	CHECK(scion::path_collection_carry_over(*new_paths, old_paths, paths[1]) == nullptr);
	CHECK(scion::path_collection_carry_over(*new_paths, old_paths, nullptr) == nullptr);
	CHECK(scion::path_collection_carry_over(*new_paths, nullptr, nullptr) == nullptr);
}

} // namespace
