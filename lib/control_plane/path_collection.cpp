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

#include <cassert>
#include <memory>
#include <new>
#include <utility>

#include "common/path_collection.hpp"
#include "control_plane/graph.hpp"
#include "control_plane/network.hpp"
#include "control_plane/path_collection.hpp"
#include "control_plane/segment.hpp"
#include "control_plane/topology.hpp"
#include "data_plane/path.hpp"

namespace scion
{

Result<std::unique_ptr<PathCollection>> path_collection_fetch(const Network &network, scion_ia dst, unsigned int opt)
{
	const Topology &topology = *network.topology;
	const scion_ia src = topology.ia;

	std::unique_ptr<PathCollection> new_paths(new (std::nothrow) PathCollection);
	if (new_paths == nullptr) {
		return fail(SCION_ERR_MEM_ALLOC_FAIL);
	}

	if (src == dst) {
		// The path to the local AS is the empty path
		std::unique_ptr<Path> empty_path(new (std::nothrow) Path);
		if (empty_path == nullptr) {
			return fail(SCION_ERR_MEM_ALLOC_FAIL);
		}
		empty_path->src = src;
		empty_path->dst = dst;
		empty_path->path_type = PathType::Empty;
		new_paths->paths.push_back(std::move(empty_path));
		return new_paths;
	}

	const bool src_is_core = topology_is_local_as_core(topology);
	const Result<bool> dst_is_core = dst_core_check(topology, src, dst);
	if (!dst_is_core) {
		return fail(dst_is_core.error());
	}

	const Result<SplitSegments> split_requests = split_segments(src, src_is_core, dst, *dst_is_core);
	if (!split_requests) {
		return fail(split_requests.error());
	}

	// A segment type that is not needed gives an empty list.
	PathSegmentList ups;
	PathSegmentList cores;
	PathSegmentList downs;

	if (split_requests->has_up) {
		Result<PathSegmentList> lookup = path_segments_lookup(network, split_requests->up_src, split_requests->up_dst);
		if (!lookup) {
			return fail(lookup.error());
		}
		ups = std::move(*lookup);
	}

	if (split_requests->has_core) {
		Result<PathSegmentList> lookup = path_segments_lookup(
			network, split_requests->core_src, split_requests->core_dst);
		if (!lookup) {
			return fail(lookup.error());
		}
		cores = std::move(*lookup);
	}

	if (split_requests->has_down) {
		Result<PathSegmentList> lookup = path_segments_lookup(
			network, split_requests->down_src, split_requests->down_dst);
		if (!lookup) {
			return fail(lookup.error());
		}
		downs = std::move(*lookup);
	}

	const Error err = build_paths(
		src, dst, topology, ups.segments, cores.segments, downs.segments, new_paths->paths, opt);
	if (err != kOk) {
		return fail(err);
	}

	return new_paths;
}

} // namespace scion

extern "C" {

int scion_path_collection_fetch(
	const struct scion_network *network, scion_ia dst, unsigned int opt, struct scion_path_collection **paths)
{
	assert(network);
	assert(paths);

	scion::Result<std::unique_ptr<scion::PathCollection>> fetched = scion::path_collection_fetch(*network, dst, opt);
	if (!fetched) {
		return fetched.error();
	}

	*paths = fetched->release();
	return 0;
}

} // extern "C"
