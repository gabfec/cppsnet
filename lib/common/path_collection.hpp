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
#pragma once

#include <cstddef>
#include <memory>
#include <utility>
#include <vector>

#include "data_plane/path.hpp"
#include "scion/scion.h"
#include "scion/scion_path.h"
#include "scion/scion_scmp.h"
#include "util/sort.hpp"

/**
 * A collection of paths, the type behind the opaque struct scion_path_collection of the C API (struct
 * scion_path_collection of csnet). Defined at global scope under its C name; alias scion::PathCollection.
 *
 * The collection owns its paths. The pointers of paths stay valid when the vector is sorted or filtered (the paths are
 * heap allocated); selectors and sockets keep raw pointers to paths of the collection.
 */
struct scion_path_collection {
	std::vector<std::unique_ptr<scion::Path>> paths;
};

namespace scion {

using PathCollection = ::scion_path_collection;

/**
 * Marks the paths that an SCMP error affects as down: sets down_since to the current monotonic time in nanoseconds
 * (+ 1, so that it is never 0). A path that is already down keeps the time of its first mark. Uses
 * path_is_affected_by_scmp_error().
 */
void path_collection_mark_down(PathCollection &paths, const scion_scmp_error &error);

/**
 * Takes over the down marks of the old paths to the paths of the new collection that are the same
 * (path_is_same()). Returns the new path that is the same as old_current, or nullptr if there is none or old_paths
 * is nullptr.
 */
[[nodiscard]] Path *path_collection_carry_over(
	PathCollection &new_paths, const PathCollection *old_paths, const Path *old_current);

/**
 * Keeps the paths for which keep(Path &) returns true, the others are destroyed (scion_path_collection_filter()). The
 * list of csnet evaluates the predicate from the last path to the first one, a predicate with a side effect sees the
 * paths in that order.
 */
template <class Predicate>
void path_collection_filter(PathCollection &paths, Predicate &&keep)
{
	std::vector<bool> kept(paths.paths.size());
	for (std::size_t i = paths.paths.size(); i > 0; i--) {
		kept[i - 1] = keep(*paths.paths[i - 1]);
	}

	std::size_t out = 0;
	for (std::size_t i = 0; i < paths.paths.size(); i++) {
		if (kept[i]) {
			if (out != i) {
				paths.paths[out] = std::move(paths.paths[i]);
			}
			out++;
		}
	}
	paths.paths.resize(out);
}

/**
 * Sorts the paths with the merge sort of csnet (util/sort.hpp, scion_path_collection_sort()). compare(Path &, Path &)
 * returns a negative number, 0 or a positive number.
 */
template <class Compare>
void path_collection_sort(PathCollection &paths, Compare &&compare, bool ascending)
{
	merge_sort(
		paths.paths,
		[&compare](const std::unique_ptr<Path> &a, const std::unique_ptr<Path> &b) { return compare(*a, *b); },
		ascending);
}

/** Prints the paths grouped by their number of hops (scion_path_collection_print()). Prints nothing if it is empty. */
void path_collection_print(const PathCollection &paths);

} // namespace scion
