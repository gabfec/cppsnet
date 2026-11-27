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

// Tests of the path collection and its C API. csnet has no test of its own for it (its functions are used by the tests
// of the policies and of the sockets), so all the tests here are C++ only.

#include "testing.hpp"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <string>
#include <unistd.h>
#include <vector>

#include <scion/scion_path.h>

#include "common/path_collection.hpp"
#include "control_plane/network.hpp"
#include "control_plane/path_collection.hpp"
#include "control_plane/topology.hpp"
#include "data_plane/path.hpp"

namespace
{

// A SCION path through the given interfaces of the AS 1-ff00:0:110 (two interfaces per AS: the ids are only used to
// tell the paths apart).
scion::Path *add_path(scion::PathCollection &collection, std::vector<scion_ifid> ifids, std::uint32_t mtu = 1280)
{
	auto path = std::make_unique<scion::Path>();
	path->path_type = scion::PathType::Scion;
	path->metadata = std::make_unique<scion::PathMetadata>();
	path->metadata->mtu = mtu;
	scion_ia ia = parse_ia("1-ff00:0:110");
	for (const scion_ifid id : ifids) {
		path->metadata->interfaces.push_back({ .id = id, .ia = ia++ });
	}
	scion::Path *raw = path.get();
	collection.paths.push_back(std::move(path));
	return raw;
}

// Runs a function and returns what it printed to stdout.
template <class Function> std::string capture_stdout(Function function)
{
	(void)fflush(stdout);
	const int saved = dup(STDOUT_FILENO);
	std::FILE *file = std::tmpfile();
	REQUIRE(file != nullptr);
	(void)dup2(fileno(file), STDOUT_FILENO);

	function();

	(void)fflush(stdout);
	(void)dup2(saved, STDOUT_FILENO);
	(void)close(saved);

	std::string output;
	(void)std::rewind(file);
	char buffer[256];
	std::size_t n;
	while ((n = std::fread(buffer, 1, sizeof(buffer), file)) > 0) {
		output.append(buffer, n);
	}
	(void)std::fclose(file);
	return output;
}

scion_scmp_error external_interface_down(scion_ia ia, scion_ifid interface)
{
	scion_scmp_error error{};
	error.type = SCION_SCMP_TYPE_EXTERNAL_INTERFACE_DOWN;
	error.info.external_interface_down.ia = ia;
	error.info.external_interface_down.interface = interface;
	return error;
}

} // namespace

TEST_CASE("path_collection: free_null")
{
	scion_path_collection_free(nullptr);
}

TEST_CASE("path_collection: first_pop_size")
{
	scion::PathCollection collection;
	CHECK(scion_path_collection_size(&collection) == 0);
	CHECK(scion_path_collection_first(&collection) == nullptr);
	CHECK(scion_path_collection_pop(&collection) == nullptr);

	scion::Path *one = add_path(collection, { 1, 2 });
	scion::Path *two = add_path(collection, { 3, 4 });
	scion::Path *three = add_path(collection, { 5, 6 });
	CHECK(scion_path_collection_size(&collection) == 3);
	CHECK(scion_path_collection_first(&collection) == one);

	// The caller owns the popped path
	scion_path *popped = scion_path_collection_pop(&collection);
	CHECK(popped == one);
	CHECK(scion_path_collection_size(&collection) == 2);
	CHECK(scion_path_collection_first(&collection) == two);
	scion_path_free(popped);

	CHECK(scion_path_collection_pop(&collection) == two);
	CHECK(scion_path_collection_pop(&collection) == three);
	CHECK(scion_path_collection_pop(&collection) == nullptr);
	CHECK(scion_path_collection_size(&collection) == 0);

	// The collection freed the paths it still held
	scion_path_free(two);
	scion_path_free(three);
}

TEST_CASE("path_collection: free_frees_the_paths")
{
	auto *collection = new scion::PathCollection;
	add_path(*collection, { 1, 2 });
	add_path(*collection, { 3, 4 });
	scion_path_collection_free(collection);
}

TEST_CASE("path_collection: find")
{
	scion::PathCollection collection;
	add_path(collection, { 1, 2 }, 1280);
	scion::Path *first_1400 = add_path(collection, { 3, 4 }, 1400);
	add_path(collection, { 5, 6 }, 1400);

	std::uint32_t wanted = 1400;
	scion_path_predicate predicate = {
		.fn = [](scion_path *path, void *ctx) { return path->metadata->mtu == *static_cast<std::uint32_t *>(ctx); },
		.ctx = &wanted
	};
	CHECK(scion_path_collection_find(&collection, predicate) == first_1400);

	wanted = 9000;
	CHECK(scion_path_collection_find(&collection, predicate) == nullptr);

	scion::PathCollection empty;
	CHECK(scion_path_collection_find(&empty, predicate) == nullptr);
}

TEST_CASE("path_collection: sort")
{
	scion::PathCollection collection;
	scion::Path *a = add_path(collection, { 1, 2 }, 1400);
	scion::Path *b = add_path(collection, { 3, 4 }, 1280);
	scion::Path *c = add_path(collection, { 5, 6 }, 1500);

	int calls = 0;
	const auto compare = [](scion_path *one, scion_path *two, void *ctx) {
		(*static_cast<int *>(ctx))++;
		return (one->metadata->mtu > two->metadata->mtu) - (one->metadata->mtu < two->metadata->mtu);
	};

	scion_path_collection_sort(&collection, { .fn = compare, .ctx = &calls, .ascending = true });
	CHECK(calls > 0);
	CHECK(collection.paths[0].get() == b);
	CHECK(collection.paths[1].get() == a);
	CHECK(collection.paths[2].get() == c);

	scion_path_collection_sort(&collection, { .fn = compare, .ctx = &calls, .ascending = false });
	CHECK(collection.paths[0].get() == c);
	CHECK(collection.paths[1].get() == a);
	CHECK(collection.paths[2].get() == b);

	// The paths are the same objects after sorting
	CHECK(scion_path_collection_size(&collection) == 3);
}

// The paths that are equal for the comparator end up in the order of the merge sort of csnet.
TEST_CASE("path_collection: sort_equal_paths")
{
	scion::PathCollection collection;
	scion::Path *a = add_path(collection, { 1, 2 });
	scion::Path *b = add_path(collection, { 3, 4 });
	scion::Path *c = add_path(collection, { 5, 6 });
	scion::Path *d = add_path(collection, { 7, 8 });

	const auto all_equal = [](scion_path *, scion_path *, void *) { return 0; };
	scion_path_collection_sort(&collection, { .fn = all_equal, .ctx = nullptr, .ascending = true });

	// [a, b] and [c, d]: the right element of a tie goes first, so [b, a] and [d, c], and then [d, c, b, a].
	CHECK(collection.paths[0].get() == d);
	CHECK(collection.paths[1].get() == c);
	CHECK(collection.paths[2].get() == b);
	CHECK(collection.paths[3].get() == a);
}

TEST_CASE("path_collection: filter")
{
	scion::PathCollection collection;
	add_path(collection, { 1, 2 }, 1280);
	scion::Path *b = add_path(collection, { 3, 4 }, 1400);
	add_path(collection, { 5, 6 }, 1200);
	scion::Path *d = add_path(collection, { 7, 8 }, 1500);

	// csnet filters from the last path to the first one, a predicate with a side effect sees them in that order
	std::vector<std::uint32_t> seen;
	scion_path_predicate predicate = { .fn =
										   [](scion_path *path, void *ctx) {
											   static_cast<std::vector<std::uint32_t> *>(ctx)->push_back(
												   path->metadata->mtu);
											   return path->metadata->mtu >= 1400;
										   },
		.ctx = &seen };

	scion_path_collection_filter(&collection, predicate);

	CHECK(seen == std::vector<std::uint32_t>{ 1500, 1200, 1400, 1280 });
	REQUIRE(scion_path_collection_size(&collection) == 2);
	CHECK(collection.paths[0].get() == b);
	CHECK(collection.paths[1].get() == d);

	// Everything filtered out
	scion_path_predicate none = { .fn = [](scion_path *, void *) { return false; }, .ctx = nullptr };
	scion_path_collection_filter(&collection, none);
	CHECK(scion_path_collection_size(&collection) == 0);
}

TEST_CASE("path_collection: as_array")
{
	scion::PathCollection collection;
	scion::Path *a = add_path(collection, { 1, 2 });
	scion::Path *b = add_path(collection, { 3, 4 });

	size_t len = 0;
	scion_path **array = scion_path_collection_as_array(&collection, &len);
	REQUIRE(array != nullptr);
	REQUIRE(len == 2);
	CHECK(array[0] == a);
	CHECK(array[1] == b);
	free(array);

	scion::PathCollection empty;
	len = 99;
	array = scion_path_collection_as_array(&empty, &len);
	CHECK(len == 0);
	free(array);
}

TEST_CASE("path_collection: print")
{
	SUBCASE("nothing")
	{
		scion::PathCollection collection;
		CHECK(capture_stdout([&] { scion_path_collection_print(&collection); }).empty());
		CHECK(capture_stdout([] { scion_path_collection_print(nullptr); }).empty());
	}

	SUBCASE("the empty path")
	{
		scion::PathCollection collection;
		collection.paths.push_back(std::make_unique<scion::Path>());
		const std::string output = capture_stdout([&] { scion_path_collection_print(&collection); });
		CHECK(output.starts_with("Available paths:\n0 Hops:\n[0]:  "));
	}

	SUBCASE("paths are grouped by the number of hops")
	{
		scion::PathCollection collection;
		add_path(collection, { 1, 2 });
		add_path(collection, { 3, 4 });
		add_path(collection, { 5, 6, 7, 8 });
		const std::string output = capture_stdout([&] { scion_path_collection_print(&collection); });
		CHECK(output.starts_with("Available paths:\n2 Hops:\n[0]:  "));
		CHECK(output.find("[1]:  ") != std::string::npos);
		CHECK(output.find("3 Hops:\n[2]:  ") != std::string::npos);
		// Each group is announced once
		CHECK(output.find("2 Hops:", output.find("2 Hops:") + 1) == std::string::npos);
	}

	SUBCASE("paths without metadata")
	{
		scion::PathCollection collection;
		auto path = std::make_unique<scion::Path>();
		path->path_type = scion::PathType::Scion;
		collection.paths.push_back(std::move(path));
		const std::string output = capture_stdout([&] { scion_path_collection_print(&collection); });
		CHECK(output.find("[0]: Path priniting unavailable due to missing metadata.") != std::string::npos);
	}
}

TEST_CASE("path_collection: mark_down")
{
	scion::PathCollection collection;
	const scion_ia first_ia = parse_ia("1-ff00:0:110");
	scion::Path *uses_link = add_path(collection, { 10, 11 });
	scion::Path *other = add_path(collection, { 20, 21 });
	scion::Path *already_down = add_path(collection, { 10, 12 });
	already_down->down_since = 5;
	auto empty_path = std::make_unique<scion::Path>();
	scion::Path *empty = empty_path.get();
	collection.paths.push_back(std::move(empty_path));

	// The first interface of every path is of the AS first_ia
	scion::path_collection_mark_down(collection, external_interface_down(first_ia, 10));

	CHECK(uses_link->down_since != 0);
	CHECK(other->down_since == 0);
	// A path that is already down keeps the time of its first mark
	CHECK(already_down->down_since == 5);
	CHECK(empty->down_since == 0);

	// Another kind of error does not affect the paths
	scion_scmp_error too_big{};
	too_big.type = SCION_SCMP_TYPE_PACKET_TOO_BIG;
	too_big.info.packet_too_big.mtu = 1000;
	scion::path_collection_mark_down(collection, too_big);
	CHECK(other->down_since == 0);
}

TEST_CASE("path_collection: carry_over")
{
	scion::PathCollection old_paths;
	scion::Path *old_one = add_path(old_paths, { 10, 11 });
	scion::Path *old_two = add_path(old_paths, { 20, 21 });
	old_one->down_since = 7;
	old_two->down_since = 0;

	// The new paths are in another order and one of them is new
	scion::PathCollection new_paths;
	scion::Path *new_two = add_path(new_paths, { 20, 21 });
	scion::Path *new_other = add_path(new_paths, { 30, 31 });
	scion::Path *new_one = add_path(new_paths, { 10, 11 });
	new_other->down_since = 99;

	SUBCASE("the current path is carried over")
	{
		scion::Path *current = scion::path_collection_carry_over(new_paths, &old_paths, old_one);
		CHECK(current == new_one);
		CHECK(new_one->down_since == 7);
		CHECK(new_two->down_since == 0);
		// A new path keeps what it had
		CHECK(new_other->down_since == 99);
	}

	SUBCASE("the current path is not in the new paths")
	{
		scion::Path *old_gone = add_path(old_paths, { 40, 41 });
		CHECK(scion::path_collection_carry_over(new_paths, &old_paths, old_gone) == nullptr);
		CHECK(new_one->down_since == 7);
	}

	SUBCASE("no old paths")
	{
		CHECK(scion::path_collection_carry_over(new_paths, nullptr, old_one) == nullptr);
		CHECK(new_one->down_since == 0);
	}

	SUBCASE("no current path")
	{
		CHECK(scion::path_collection_carry_over(new_paths, &old_paths, nullptr) == nullptr);
		CHECK(new_one->down_since == 7);
	}
}

// The path to the local AS is the empty path and needs no control service.
TEST_CASE("path_collection: fetch_local_as")
{
	scion::Topology topology;
	topology.ia = parse_ia("1-ff00:0:110");
	struct scion_network network = { .topology = &topology };

	scion_path_collection *paths = nullptr;
	REQUIRE(scion_path_collection_fetch(&network, topology.ia, 0, &paths) == 0);
	REQUIRE(paths != nullptr);

	REQUIRE(scion_path_collection_size(paths) == 1);
	scion_path *path = scion_path_collection_first(paths);
	REQUIRE(path != nullptr);
	CHECK(path->path_type == scion::PathType::Empty);
	CHECK(path->src == topology.ia);
	CHECK(path->dst == topology.ia);
	CHECK(path->metadata == nullptr);
	CHECK(path->weight == 0);
	CHECK(path->down_since == 0);
	CHECK(scion_path_get_numhops(path) == 0);

	scion_path_collection_free(paths);
}
