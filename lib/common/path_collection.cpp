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

#include <scion/scion_path.h>

#include <algorithm>
#include <cassert>
#include <cinttypes>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <memory>
#include <utility>
#include <vector>

#include "common/path_collection.hpp"
#include "data_plane/path.hpp"
#include "util/sort.hpp"

namespace scion
{

namespace
{

// The monotonic time in nanoseconds, plus one so that it is never 0 (0 means "not down").
std::uint64_t now_ns() noexcept
{
	timespec now{};
	(void)clock_gettime(CLOCK_MONOTONIC, &now);
	return static_cast<std::uint64_t>(now.tv_sec) * 1000000000ULL + static_cast<std::uint64_t>(now.tv_nsec) + 1;
}

} // namespace

void path_collection_mark_down(PathCollection &paths, const scion_scmp_error &error)
{
	const std::uint64_t now = now_ns();
	for (const std::unique_ptr<Path> &path : paths.paths) {
		if (path->down_since == 0 && path_is_affected_by_scmp_error(*path, error)) {
			path->down_since = now;
		}
	}
}

Path *path_collection_carry_over(PathCollection &new_paths, const PathCollection *old_paths, const Path *old_current)
{
	if (old_paths == nullptr) {
		return nullptr;
	}

	Path *new_current = nullptr;
	for (const std::unique_ptr<Path> &new_path : new_paths.paths) {
		for (const std::unique_ptr<Path> &old_path : old_paths->paths) {
			if (path_is_same(*new_path, *old_path)) {
				new_path->down_since = old_path->down_since;
				if (old_path.get() == old_current) {
					new_current = new_path.get();
				}
				break;
			}
		}
	}

	return new_current;
}

} // namespace scion

extern "C" {

void scion_path_collection_free(struct scion_path_collection *paths)
{
	// Destroys the paths too.
	delete paths;
}

struct scion_path *scion_path_collection_find(
	struct scion_path_collection *paths, struct scion_path_predicate predicate)
{
	assert(paths);

	for (const std::unique_ptr<scion::Path> &path : paths->paths) {
		if (predicate.fn(path.get(), predicate.ctx)) {
			return path.get();
		}
	}

	return nullptr;
}

struct scion_path *scion_path_collection_pop(struct scion_path_collection *paths)
{
	assert(paths);

	if (paths->paths.empty()) {
		return nullptr;
	}

	// The caller owns the path now and frees it with scion_path_free().
	scion::Path *first = paths->paths.front().release();
	paths->paths.erase(paths->paths.begin());
	return first;
}

struct scion_path *scion_path_collection_first(struct scion_path_collection *paths)
{
	assert(paths);

	return paths->paths.empty() ? nullptr : paths->paths.front().get();
}

void scion_path_collection_sort(struct scion_path_collection *paths, struct scion_path_comparator comparator)
{
	assert(paths);

	scion::merge_sort(
		paths->paths,
		[&comparator](const std::unique_ptr<scion::Path> &a, const std::unique_ptr<scion::Path> &b) {
			return comparator.fn(a.get(), b.get(), comparator.ctx);
		},
		comparator.ascending);
}

void scion_path_collection_filter(struct scion_path_collection *paths, struct scion_path_predicate predicate)
{
	assert(paths);

	// The list of csnet evaluates the predicate from the last path to the first one, a predicate with a side effect
	// sees the paths in that order.
	std::vector<bool> keep(paths->paths.size());
	for (std::size_t i = paths->paths.size(); i > 0; i--) {
		keep[i - 1] = predicate.fn(paths->paths[i - 1].get(), predicate.ctx);
	}

	std::size_t out = 0;
	for (std::size_t i = 0; i < paths->paths.size(); i++) {
		if (keep[i]) {
			if (out != i) {
				paths->paths[out] = std::move(paths->paths[i]);
			}
			out++;
		}
	}
	// The paths that are not kept are destroyed here.
	paths->paths.resize(out);
}

size_t scion_path_collection_size(const struct scion_path_collection *paths)
{
	assert(paths);

	return paths->paths.size();
}

struct scion_path **scion_path_collection_as_array(struct scion_path_collection *paths, size_t *len)
{
	assert(paths);
	assert(len);

	// The caller frees the array with free(), the paths belong to the collection.
	struct scion_path **path_array = static_cast<struct scion_path **>(
		calloc(paths->paths.size(), sizeof(*path_array)));
	if (path_array == nullptr && !paths->paths.empty()) {
		*len = 0;
		return nullptr;
	}

	size_t i = 0;
	for (const std::unique_ptr<scion::Path> &path : paths->paths) {
		path_array[i++] = path.get();
	}

	*len = i;

	return path_array;
}

void scion_path_collection_print(const struct scion_path_collection *paths)
{
	if (!paths || paths->paths.empty()) {
		return;
	}

	(void)printf("Available paths:\n");
	uint16_t i = 0;
	size_t length = 0;
	for (const std::unique_ptr<scion::Path> &path : paths->paths) {
		if (path->path_type == scion::PathType::Empty) {
			if (i == 0) {
				(void)printf("0 Hops:\n");
			}
		} else {
			if (path->metadata == nullptr || path->metadata->interfaces.empty()) {
				(void)printf("[%" PRIu16 "]: Path priniting unavailable due to missing metadata."
							 "(IMPORTANT: deserialized paths can never be printed as the metadata is never present)\n",
					i);
				i++;
				continue;
			}

			size_t current_length = scion_path_get_numhops(path.get());

			if (current_length > length) {
				length = current_length;
				(void)printf("%zu Hops:\n", length);
			}
		}

		(void)printf("[%" PRIu16 "]:  ", i);
		scion_path_print(path.get());

		i++;
	}
}

} // extern "C"
