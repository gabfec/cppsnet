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

#include <scion/scion_policy.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <sys/time.h>
#include <unordered_map>

#include "common/path_collection.hpp"
#include "control_plane/policy.hpp"
#include "control_plane/path_metadata.hpp"
#include "data_plane/path.hpp"
#include "util/sort.hpp"
#include "util/timeval.hpp"

namespace scion
{

namespace
{

using PathPtr = std::unique_ptr<Path>;

// The comparators return -1, 0 or 1 like the C ones, the sort is util/sort.hpp: elements that are equal end up in the
// same order as in csnet.

int compare_hops(const Path &path_one, const Path &path_two)
{
	const std::size_t hops_one = path_numhops(path_one);
	const std::size_t hops_two = path_numhops(path_two);

	return (hops_one > hops_two) - (hops_one < hops_two);
}

// Paths without metadata (empty paths) have no MTU.
std::uint32_t path_mtu(const Path &path)
{
	return path.metadata != nullptr ? path.metadata->mtu : 0;
}

int compare_mtu(const Path &path_one, const Path &path_two)
{
	const std::uint32_t mtu_one = path_mtu(path_one);
	const std::uint32_t mtu_two = path_mtu(path_two);

	const int ret = (mtu_one > mtu_two) - (mtu_one < mtu_two);
	if (ret == 0) {
		// use hop count as secondary sorting criteria
		return -compare_hops(path_one, path_two);
	}

	return ret;
}

// timercmp(a, b, >) and timercmp(a, b, <)
bool timeval_greater(const timeval &a, const timeval &b)
{
	return a.tv_sec == b.tv_sec ? a.tv_usec > b.tv_usec : a.tv_sec > b.tv_sec;
}

// timeradd
timeval timeval_add(const timeval &a, const timeval &b)
{
	timeval sum{};
	sum.tv_sec = a.tv_sec + b.tv_sec;
	sum.tv_usec = a.tv_usec + b.tv_usec;
	if (sum.tv_usec >= 1000000) {
		sum.tv_sec++;
		sum.tv_usec -= 1000000;
	}
	return sum;
}

// The sum of the latencies of the hops of the path, std::nullopt-like (false) if the path has no latency information
// or one of the hops has an unknown latency.
bool total_latency(const Path &path, timeval &total)
{
	const PathMetadata *metadata = path.metadata.get();
	if (metadata == nullptr || metadata->latencies.empty()) {
		return false;
	}

	total = timeval{};
	for (std::size_t j = 0; j + 1 < metadata->interfaces.size() && j < metadata->latencies.size(); j++) {
		const timeval &latency = metadata->latencies[j];

		// The total latency is unknown if an entry is missing
		if (SCION_PATH_METADATA_LATENCY_IS_UNSET(latency)) {
			return false;
		}

		total = timeval_add(total, latency);
	}

	return true;
}

// The lowest bandwidth of the hops of the path, false if the path has no bandwidth information or one of the hops has
// an unknown bandwidth.
bool min_bandwidth(const Path &path, std::uint64_t &min)
{
	const PathMetadata *metadata = path.metadata.get();
	if (metadata == nullptr || metadata->bandwidths.empty()) {
		return false;
	}

	min = UINT64_MAX;
	for (std::size_t j = 0; j + 1 < metadata->interfaces.size() && j < metadata->bandwidths.size(); j++) {
		const std::uint64_t bandwidth = metadata->bandwidths[j];

		// The bandwidth is unknown if an entry is missing
		if (SCION_PATH_METADATA_BANDWIDTH_IS_UNSET(bandwidth)) {
			return false;
		}

		min = std::min(min, bandwidth);
	}

	return min != UINT64_MAX;
}

} // namespace

void policy_least_hops(PathCollection &paths)
{
	merge_sort(paths.paths, [](const PathPtr &a, const PathPtr &b) { return compare_hops(*a, *b); }, true);
}

void policy_highest_mtu(PathCollection &paths)
{
	merge_sort(paths.paths, [](const PathPtr &a, const PathPtr &b) { return compare_mtu(*a, *b); }, false);
}

void policy_lowest_latency(PathCollection &paths)
{
	// Paths with an unknown total latency are not in the map.
	std::unordered_map<const Path *, timeval> latencies;
	for (const PathPtr &path : paths.paths) {
		timeval total{};
		if (total_latency(*path, total)) {
			latencies.emplace(path.get(), total);
		}
	}

	merge_sort(
		paths.paths,
		[&latencies](const PathPtr &path_one, const PathPtr &path_two) {
			const auto one = latencies.find(path_one.get());
			const auto two = latencies.find(path_two.get());

			if (one != latencies.end() && two != latencies.end()) {
				if (timeval_greater(one->second, two->second)) {
					return 1;
				}

				if (timeval_less(one->second, two->second)) {
					return -1;
				}
			} else {
				if (one != latencies.end()) {
					return -1;
				}

				if (two != latencies.end()) {
					return 1;
				}
			}

			// use hop count as secondary sorting criteria
			return compare_hops(*path_one, *path_two);
		},
		true);
}

void policy_highest_bandwidth(PathCollection &paths)
{
	// Paths with an unknown bandwidth are not in the map.
	std::unordered_map<const Path *, std::uint64_t> bandwidths;
	for (const PathPtr &path : paths.paths) {
		std::uint64_t min = 0;
		if (min_bandwidth(*path, min)) {
			bandwidths.emplace(path.get(), min);
		}
	}

	merge_sort(
		paths.paths,
		[&bandwidths](const PathPtr &path_one, const PathPtr &path_two) {
			const auto one = bandwidths.find(path_one.get());
			const auto two = bandwidths.find(path_two.get());

			if (one != bandwidths.end() && two != bandwidths.end()) {
				const int cmp = (one->second > two->second) - (two->second > one->second);

				if (cmp != 0) {
					return cmp;
				}
			} else {
				if (one != bandwidths.end()) {
					return 1;
				}

				if (two != bandwidths.end()) {
					return -1;
				}
			}

			// use hop count as secondary sorting criteria
			return -compare_hops(*path_one, *path_two);
		},
		false);
}

void policy_min_mtu(PathCollection &paths, std::uint32_t min_mtu)
{
	// The same as scion_path_collection_filter() with the predicate "mtu >= min_mtu"
	std::erase_if(paths.paths, [min_mtu](const PathPtr &path) { return path_mtu(*path) < min_mtu; });
}

namespace
{

// The functions of the policies of the C API

void sort_least_hops(struct scion_path_collection *paths, void *)
{
	policy_least_hops(*paths);
}

void sort_highest_mtu(struct scion_path_collection *paths, void *)
{
	policy_highest_mtu(*paths);
}

void sort_lowest_latency(struct scion_path_collection *paths, void *)
{
	policy_lowest_latency(*paths);
}

void sort_highest_bandwidth(struct scion_path_collection *paths, void *)
{
	policy_highest_bandwidth(*paths);
}

void filter_min_mtu(struct scion_path_collection *paths, void *ctx)
{
	policy_min_mtu(*paths, *static_cast<const std::uint32_t *>(ctx));
}

} // namespace

} // namespace scion

extern "C" {

const struct scion_policy scion_policy_least_hops = { .fn = scion::sort_least_hops, .ctx = nullptr };

const struct scion_policy scion_policy_highest_mtu = { .fn = scion::sort_highest_mtu, .ctx = nullptr };

const struct scion_policy scion_policy_lowest_latency = { .fn = scion::sort_lowest_latency, .ctx = nullptr };

const struct scion_policy scion_policy_highest_bandwidth = { .fn = scion::sort_highest_bandwidth, .ctx = nullptr };

struct scion_policy scion_policy_min_mtu(uint32_t *mtu)
{
	return { .fn = scion::filter_min_mtu, .ctx = mtu };
}

} // extern "C"
