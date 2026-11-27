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

#include "control_plane/graph.hpp"

#include <algorithm>
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <new>
#include <utility>
#include <vector>

#include "common/as_entry.hpp"
#include "common/hop_field.hpp"
#include "common/info_field.hpp"
#include "common/isd_as.hpp"
#include "control_plane/path_metadata.hpp"
#include "data_plane/path.hpp"
#include "util/endian.hpp"

namespace scion
{

namespace
{

// ##################################################################
// ########################## Data structures #######################
// ##################################################################

// The graph and the path solutions are kept in vectors in the order of insertion, like the linked lists of csnet: the
// order of the extracted paths (and so of the final paths) depends on it.

// A segment that is an input of the graph together with its type. The segment belongs to the caller.
struct InputSegment {
	const PathSegment *segment;
	SegmentType type;
};

// A vertex is an AS, or (for peering) the pair of ASes and interfaces of a peering link.
struct Vertex {
	scion_ia ia = 0;
	// For peering:
	scion_ia up_ia = 0;
	std::uint16_t up_ifid = 0;
	scion_ia down_ia = 0;
	std::uint16_t down_ifid = 0;

	friend bool operator==(const Vertex &, const Vertex &) = default;
};

Vertex vertex_from_ia(scion_ia ia)
{
	Vertex v;
	v.ia = ia;
	return v;
}

Vertex vertex_from_peer(scion_ia up_ia, std::uint16_t up_ifid, scion_ia down_ia, std::uint16_t down_ifid)
{
	Vertex v;
	v.up_ia = up_ia;
	v.up_ifid = up_ifid;
	v.down_ia = down_ia;
	v.down_ifid = down_ifid;
	return v;
}

void reverse_vertex(Vertex &v)
{
	std::swap(v.up_ia, v.down_ia);
	std::swap(v.up_ifid, v.down_ifid);
}

// An edge of the graph: a segment from one vertex to another, or a part of it.
struct Edge {
	std::size_t weight = 0;
	// The index of the AS entry where the path leaves the segment (0 for the whole segment)
	std::size_t shortcut = 0;
	// The index (1 based) of the peer entry, 0 if the edge is no peering link
	std::uint16_t peer = 0;
};

// The edges between two vertices, one per segment.
struct EdgeEntry {
	const InputSegment *segment;
	Edge edge;
};

struct DestinationEntry {
	Vertex dst;
	std::vector<EdgeEntry> edges;
};

struct SourceEntry {
	Vertex src;
	std::vector<DestinationEntry> destinations;
};

// The directed multigraph: source vertex -> destination vertex -> segment -> edge
struct Graph {
	std::vector<SourceEntry> sources;
	// The input segments, the edges point to them: the vector is reserved before the first segment is added
	std::vector<InputSegment> input_segments;
};

template <class T, class Key> T *find_entry(std::vector<T> &entries, const Key &key, Key T::*member)
{
	for (T &entry : entries) {
		if (entry.*member == key) {
			return &entry;
		}
	}
	return nullptr;
}

void add_edge(Graph &graph, const Vertex &src, const Vertex &dst, const InputSegment *seg, const Edge &edge)
{
	SourceEntry *src_entry = find_entry(graph.sources, src, &SourceEntry::src);
	if (src_entry == nullptr) {
		src_entry = &graph.sources.emplace_back();
		src_entry->src = src;
	}

	DestinationEntry *dst_entry = find_entry(src_entry->destinations, dst, &DestinationEntry::dst);
	if (dst_entry == nullptr) {
		dst_entry = &src_entry->destinations.emplace_back();
		dst_entry->dst = dst;
	}

	// An edge of the same segment between the same vertices is replaced. This should never happen.
	for (EdgeEntry &entry : dst_entry->edges) {
		if (entry.segment == seg) {
			entry.edge = edge;
			return;
		}
	}
	dst_entry->edges.push_back({ seg, edge });
}

// A solution (a path through the graph): the edges that were taken, where it currently is and what it costs.
struct SolutionEdge {
	const Edge *edge;
	const Vertex *src;
	const Vertex *dst;
	const InputSegment *segment;
};

struct PathSolution {
	std::vector<SolutionEdge> edges;
	const Vertex *current_vertex;
	const InputSegment *current_seg;
	std::size_t cost;
};

// ##################################################################
// ####################### dmg Construction #########################
// ##################################################################

// Adds the edges of a segment to the graph
Error traverse_segment(Graph &graph, const InputSegment *seg)
{
	const std::vector<AsEntry> &as_entries = seg->segment->as_entries;
	const std::size_t as_entries_length = as_entries.size();

	if (as_entries_length == 0) {
		// as_entries_length - 1 below would underflow and index far out of bounds
		return SCION_ERR_GENERIC;
	}

	if (seg->type == SegmentType::Core) {
		add_edge(graph, vertex_from_ia(as_entries[as_entries_length - 1].local), vertex_from_ia(as_entries[0].local),
			seg, Edge{ .weight = as_entries_length - 1, .shortcut = 0, .peer = 0 });
		return kOk;
	}

	// An edge of the segment: the vertices and the index of the peer entry
	struct Tuple {
		Vertex src;
		Vertex dst;
		std::uint16_t peer;
	};

	const scion_ia pinned_ia = as_entries[as_entries_length - 1].local;
	std::vector<Tuple> tuples;
	for (std::size_t i = as_entries_length; i > 0; i--) {
		const AsEntry &curr_as_entry = as_entries[i - 1];
		const scion_ia current_ia = curr_as_entry.local;
		tuples.clear();

		if (i != as_entries_length) {
			tuples.push_back({ vertex_from_ia(pinned_ia), vertex_from_ia(current_ia), 0 });
		}

		// Peer Entries
		for (std::size_t j = 0; j < curr_as_entry.peer_entries.size(); j++) {
			const PeerEntry &peer_entry = curr_as_entry.peer_entries[j];
			tuples.push_back({ vertex_from_ia(pinned_ia),
				vertex_from_peer(
					current_ia, peer_entry.hop_field.cons_ingress, peer_entry.peer, peer_entry.peer_interface),
				static_cast<std::uint16_t>(j + 1) });
		}

		for (Tuple &t : tuples) {
			std::size_t weight = as_entries_length - i;

			if (seg->type == SegmentType::Down) {
				reverse_vertex(t.dst);
				std::swap(t.src, t.dst);
				if (t.peer != 0) {
					weight += 1;
				}
			}
			add_edge(graph, t.src, t.dst, seg, Edge{ .weight = weight, .shortcut = i - 1, .peer = t.peer });
		}
	}
	return kOk;
}

// Creates a directed multigraph from the provided segments: all the ups are of type UP, the cores of type CORE and
// the downs of type DOWN.
Error new_dmg(Graph &graph, std::span<const PathSegment> ups, std::span<const PathSegment> cores,
	std::span<const PathSegment> downs)
{
	graph.input_segments.reserve(ups.size() + cores.size() + downs.size());

	const auto add_segments = [&graph](std::span<const PathSegment> segments, SegmentType type) -> Error {
		for (const PathSegment &segment : segments) {
			graph.input_segments.push_back({ &segment, type });
			const Error err = traverse_segment(graph, &graph.input_segments.back());
			if (err != kOk) {
				return err;
			}
		}
		return kOk;
	};

	Error err = add_segments(ups, SegmentType::Up);
	if (err != kOk) {
		return err;
	}
	err = add_segments(cores, SegmentType::Core);
	if (err != kOk) {
		return err;
	}
	return add_segments(downs, SegmentType::Down);
}

// ##################################################################
// ######################## Path Extraction #########################
// ##################################################################

bool valid_next_seg(const InputSegment *curr_seg, const InputSegment *next_seg)
{
	if (curr_seg == nullptr) {
		// If we have no current segment, any segment can be first.
		// https://github.com/scionproto/scion/blob/master/private/path/combinator/graph.go#L599 (Last visited May 14th
		// 2024)
		return true;
	}
	if (next_seg == nullptr) {
		return false;
	}

	if (curr_seg->type == SegmentType::Up) {
		return next_seg->type == SegmentType::Core || next_seg->type == SegmentType::Down;
	}
	if (curr_seg->type == SegmentType::Core) {
		return next_seg->type == SegmentType::Down;
	}
	return false;
}

// Determines if the path solution a is 'less' than the path solution b. This is determined in order: number of hops,
// number of segments, segment IDs, shortcut index and peer entry index.
bool path_sol_less(const PathSolution &a, const PathSolution &b)
{
	// number of hops
	if (a.cost != b.cost) {
		return a.cost < b.cost;
	}

	// number of segments
	if (a.edges.size() != b.edges.size()) {
		return a.edges.size() < b.edges.size();
	}

	for (std::size_t i = 0; i < a.edges.size(); i++) {
		const SolutionEdge &sol_edge_a = a.edges[i];
		const SolutionEdge &sol_edge_b = b.edges[i];

		// segment IDs
		const std::uint16_t id_a = sol_edge_a.segment->segment->info.segment_id;
		const std::uint16_t id_b = sol_edge_b.segment->segment->info.segment_id;
		if (id_a != id_b) {
			return id_a < id_b;
		}

		// shortcut index
		if (sol_edge_a.edge->shortcut != sol_edge_b.edge->shortcut) {
			return sol_edge_a.edge->shortcut < sol_edge_b.edge->shortcut;
		}

		// peer entry index
		if (sol_edge_a.edge->peer != sol_edge_b.edge->peer) {
			return sol_edge_a.edge->peer < sol_edge_b.edge->peer;
		}
	}
	return false;
}

// Sorts the path solutions with path_sol_less. This is the selection sort of csnet, which is not stable: the order of
// solutions that are equal depends on it.
void sort_path_solutions(std::vector<PathSolution> &paths)
{
	for (std::size_t pos = 0; pos < paths.size(); pos++) {
		std::size_t candidate = pos;
		for (std::size_t test = pos + 1; test < paths.size(); test++) {
			if (path_sol_less(paths[test], paths[candidate])) {
				candidate = test;
			}
		}
		if (pos != candidate) {
			std::swap(paths[pos], paths[candidate]);
		}
	}
}

// Extracts all available paths from a source IA to a destination IA in a graph, sorted.
Error get_paths_from_graph(Graph &graph, scion_ia src_ia, scion_ia dst_ia, std::vector<PathSolution> &paths)
{
	const SourceEntry *src_entry = find_entry(graph.sources, vertex_from_ia(src_ia), &SourceEntry::src);
	if (src_entry == nullptr) {
		return SCION_ERR_NO_PATHS;
	}

	const Vertex dst = vertex_from_ia(dst_ia);

	// The queue is processed from the front, the solutions that were processed stay in it.
	std::vector<PathSolution> queue;
	queue.push_back({ {}, &src_entry->src, nullptr, 0 });

	for (std::size_t head = 0; head < queue.size(); head++) {
		const PathSolution current_path_sol = std::move(queue[head]);
		const SourceEntry *current_entry = find_entry(
			graph.sources, *current_path_sol.current_vertex, &SourceEntry::src);
		if (current_entry == nullptr) {
			continue;
		}

		for (const DestinationEntry &destination : current_entry->destinations) {
			const Vertex *next_vertex = &destination.dst;

			for (const EdgeEntry &edge_entry : destination.edges) {
				if (!valid_next_seg(current_path_sol.current_seg, edge_entry.segment)) {
					continue;
				}

				PathSolution new_solution{ current_path_sol.edges, next_vertex, edge_entry.segment,
					current_path_sol.cost + edge_entry.edge.weight };
				new_solution.edges.push_back(
					{ &edge_entry.edge, current_path_sol.current_vertex, next_vertex, edge_entry.segment });

				if (dst == *next_vertex) {
					paths.push_back(std::move(new_solution));
				} else {
					queue.push_back(std::move(new_solution));
				}
			}
		}
	}

	sort_path_solutions(paths);
	return kOk;
}

// ##################################################################
// ############### Convert path_solution to scion_path ################
// ##################################################################

// A segment as it goes into the raw path
struct RawSegment {
	InfoField info_field;
	std::vector<HopField> hop_fields;
};

// Implementation of https://github.com/scionproto/scion/blob/master/private/path/combinator/graph.go#L676
Result<PathRaw> segments_to_raw_path(const std::vector<RawSegment> &segments)
{
	PathMetaHdr meta = path_meta_hdr_init();
	std::vector<InfoField> infos;
	std::vector<HopField> hops;

	std::size_t i = 0;
	for (const RawSegment &segment : segments) {
		assert(i < meta.seg_len.size());
		meta.seg_len[i] = static_cast<std::uint8_t>(segment.hop_fields.size());
		infos.push_back(segment.info_field);
		hops.insert(hops.end(), segment.hop_fields.begin(), segment.hop_fields.end());
		i++;
	}

	return path_raw_init(meta, infos, hops);
}

// Implementation of https://github.com/scionproto/scion/blob/master/private/path/combinator/graph.go#L500
// Comments also mostly taken from the GO implementation.
std::uint16_t calculate_beta(const SolutionEdge &sol_edge)
{
	// If this is a peer hop, we need to set beta[i] = beta[i+1]. That is, the SegID
	// accumulator must correspond to the next (in construction order) hop.
	//
	// This is because this peering hop has a MAC that chains to its non-peering
	// counterpart, the same as what the next hop (in construction order) chains to.
	// So both this and the next hop are to be validated from the same SegID
	// accumulator value: the one for the *next* hop, calculated on the regular
	// non-peering segment.
	//
	// Note that, when traversing peer hops, the SegID accumulator is left untouched for the
	// next router on the path to use.

	std::size_t index;
	if (sol_edge.segment->type == SegmentType::Down) {
		index = sol_edge.edge->shortcut;
		if (sol_edge.edge->peer != 0) {
			index++;
		}
	} else {
		index = sol_edge.segment->segment->as_entries.size() - 1; // Last entry is not used.
		if (index == sol_edge.edge->shortcut && sol_edge.edge->peer != 0) {
			index++;
		}
	}
	std::uint16_t beta = sol_edge.segment->segment->info.segment_id;
	for (std::size_t i = 0; i < index; i++) {
		const HopEntry &curr_hop_entry = sol_edge.segment->segment->as_entries[i].hop_entry;
		beta = static_cast<std::uint16_t>(beta ^ load_be16(curr_hop_entry.hop_field.mac.data()));
	}
	return beta;
}

// Implementation of https://github.com/scionproto/scion/blob/master/private/path/combinator/graph.go#L313
// COMMENT: Some fields of segments have been left out. They are only used to compute metadata.
// COMMENT: Comments mostly copied from the GO implementation as well.

// Converts a path solution into a path. nullptr if it cannot be converted, for example if no border router serves
// the first interface.
std::unique_ptr<Path> path_solution_to_path(const PathSolution &solution, const Topology &topology)
{
	std::uint16_t mtu = std::numeric_limits<std::uint16_t>::max();
	std::uint16_t link_mtu = std::numeric_limits<std::uint16_t>::max();
	std::int64_t expiry = std::numeric_limits<std::int64_t>::max();
	std::vector<RawSegment> segments;
	std::vector<scion_path_interface> all_interfaces;
	std::vector<const AsEntry *> all_as_entries;

	// iterate through Solution Edges
	for (const SolutionEdge &curr_sol_edge : solution.edges) {
		std::vector<HopField> hops;
		std::vector<scion_path_interface> curr_interfaces;
		std::vector<const AsEntry *> curr_as_entries;
		std::uint8_t min_exp_time = std::numeric_limits<std::uint8_t>::max();

		// Segments are in construction order, regardless of whether they're
		// up or down segments. We traverse them FROM THE END. So, in reverse
		// forwarding order for down segments and in forwarding order for
		// up segments.
		// We go through each AS entry, starting from the last one until we
		// find a shortcut (which can be 0, meaning the end of the segment).

		const std::vector<AsEntry> &as_entries = curr_sol_edge.segment->segment->as_entries;
		const std::size_t shortcut = curr_sol_edge.edge->shortcut;
		for (std::size_t i = as_entries.size(); i > shortcut; i--) {
			const bool is_shortcut = (i - 1 == shortcut) && (shortcut != 0);
			const bool is_peer = (i - 1 == shortcut) && (curr_sol_edge.edge->peer != 0);
			const AsEntry &curr_as_entry = as_entries[i - 1];

			curr_as_entries.push_back(&curr_as_entry);

			HopField hop_field;
			if (!is_peer) {
				hop_field = curr_as_entry.hop_entry.hop_field;
				link_mtu = curr_as_entry.hop_entry.ingress_mtu;
			} else {
				const PeerEntry &peer = curr_as_entry.peer_entries[curr_sol_edge.edge->peer - 1u];
				hop_field = peer.hop_field;
				link_mtu = peer.peer_mtu;
			}
			hop_field.ingress_router_alert = false; // TODO: Check router alerts??
			hop_field.egress_router_alert = false;

			// COMMENT: currently we handle the interfaces differently than the GO implementation.
			// We directly keep a global list and not a list per segment.
			if (hop_field.cons_egress != 0) {
				curr_interfaces.push_back({ .id = hop_field.cons_egress, .ia = curr_as_entry.local });
			}

			if (hop_field.cons_ingress != 0 && (!is_shortcut || is_peer)) {
				curr_interfaces.push_back({ .id = hop_field.cons_ingress, .ia = curr_as_entry.local });
			}

			hops.push_back(hop_field);

			if (curr_as_entry.mtu < mtu) {
				mtu = curr_as_entry.mtu;
			}

			if (link_mtu != 0 && link_mtu < mtu) {
				mtu = link_mtu;
			}

			if (hop_field.exp_time < min_exp_time) {
				min_exp_time = hop_field.exp_time;
			}
		}

		// Put the hops in forwarding order. Needed for down segments
		// since we collected hops from the end, just like for up
		// segments.
		if (curr_sol_edge.segment->type == SegmentType::Down) {
			std::reverse(hops.begin(), hops.end());
			std::reverse(curr_interfaces.begin(), curr_interfaces.end());
			std::reverse(curr_as_entries.begin(), curr_as_entries.end());
		}

		// Create segment
		InfoField info;
		info.peer = (curr_sol_edge.edge->peer != 0);
		info.cons_dir = (curr_sol_edge.segment->type == SegmentType::Down);
		info.seg_id = calculate_beta(curr_sol_edge);
		// Note: The current GO implementation inconsistently uses both uint32 and int64 for the timestamp.
		// According to the proto definition
		// (https://github.com/scionproto/scion/blob/4b364f42c6e8343e5584ae2b6ddde6d2b8ef85ad/proto/control_plane/v1/seg.proto)
		// the timestamp can be a 64-bit signed integer. However, in the SCION dataplane specification of the Path Info
		// Field (https://docs.scion.org/en/latest/protocols/scion-header.html#info-field) the timestamp can only be
		// represented with 32 bits on the band. Hence, we downcast the timestamp to a 32-bit unsigned integer here.
		assert(curr_sol_edge.segment->segment->info.timestamp >= 0
			   && curr_sol_edge.segment->segment->info.timestamp < std::numeric_limits<std::uint32_t>::max());
		info.timestamp = static_cast<std::uint32_t>(curr_sol_edge.segment->segment->info.timestamp);

		segments.push_back({ info, std::move(hops) });

		all_interfaces.insert(all_interfaces.end(), curr_interfaces.begin(), curr_interfaces.end());
		all_as_entries.insert(all_as_entries.end(), curr_as_entries.begin(), curr_as_entries.end());

		// Expiry calculation defined in https://docs.scion.org/en/latest/protocols/scion-header.html#hop-field
		const std::int64_t curr_expiry = static_cast<std::int64_t>(info.timestamp)
										 + ((1 + static_cast<std::int64_t>(min_exp_time)) * (24 * 60 * 60) / 256);
		if (curr_expiry < expiry) {
			expiry = curr_expiry;
		}
	}

	// Set First Hop IFID
	if (all_interfaces.empty()) {
		return nullptr;
	}
	Result<Underlay> underlay = topology_next_underlay_hop(topology, all_interfaces.front().id);
	if (!underlay) {
		return nullptr;
	}

	// Create the raw path
	Result<PathRaw> raw = segments_to_raw_path(segments);
	if (!raw) {
		return nullptr;
	}

	// Populate the path
	std::unique_ptr<Path> path(new (std::nothrow) Path);
	if (path == nullptr) {
		return nullptr;
	}
	path->underlay_next_hop = *underlay;
	path->path_type = PathType::Scion;
	path->raw_path = std::move(*raw);
	// Create the path metadata
	path->metadata.reset(
		new (std::nothrow) PathMetadata(path_metadata_collect(all_interfaces, all_as_entries, mtu, expiry)));
	if (path->metadata == nullptr) {
		return nullptr;
	}
	path->weight = static_cast<std::uint32_t>(solution.cost);

	return path;
}

bool contains_loop(const Path &path)
{
	if (path.metadata == nullptr || path.metadata->interfaces.size() < 2) {
		return false;
	}

	const std::vector<scion_path_interface> &interfaces = path.metadata->interfaces;
	for (std::size_t i_outer = 1; i_outer < interfaces.size(); i_outer++) {
		bool duplicate_seen = false;
		for (std::size_t i_inner = 0; i_inner < i_outer; i_inner++) {
			if (interfaces[i_inner].ia == interfaces[i_outer].ia) {
				if (duplicate_seen) {
					return true;
				}

				duplicate_seen = true;
			}
		}
	}

	return false;
}

Error path_solution_list_to_path_list(const std::vector<PathSolution> &path_solutions,
	std::vector<std::unique_ptr<Path>> &paths, scion_ia src, scion_ia dst, const Topology &topology)
{
	// To compare paths, we use the list of ifids
	std::vector<std::vector<scion_ifid>> ifids_list;
	std::size_t paths_added = 0;

	for (const PathSolution &path_sol : path_solutions) {
		std::unique_ptr<Path> path = path_solution_to_path(path_sol, topology);
		if (path == nullptr) {
			// The conversion might fail, in that case the current path is likely garbage. We just ignore it, some
			// other conversions might have worked, giving us still a list of usable paths.
			continue;
		}

		path->dst = dst;
		path->src = src;

		// Generate the ifids to check duplicate paths.
		std::vector<scion_ifid> ifids;
		ifids.reserve(path->metadata->interfaces.size());
		for (const scion_path_interface &interface : path->metadata->interfaces) {
			ifids.push_back(interface.id);
		}

		const bool duplicate = std::find(ifids_list.begin(), ifids_list.end(), ifids) != ifids_list.end();

		if (duplicate || contains_loop(*path)) {
			continue;
		}

		ifids_list.push_back(std::move(ifids));
		paths.push_back(std::move(path));
		paths_added++;
	}

	return paths_added > 0 ? kOk : SCION_ERR_NO_PATHS;
}

} // namespace

// ##################################################################
// ##################### Complete Path building #####################
// ##################################################################

Error build_paths(scion_ia src, scion_ia dst, const Topology &topology, std::span<const PathSegment> ups,
	std::span<const PathSegment> cores, std::span<const PathSegment> downs, std::vector<std::unique_ptr<Path>> &paths,
	unsigned int opt)
{
	(void)opt;

	Graph graph;
	Error err = new_dmg(graph, ups, cores, downs);
	if (err != kOk) {
		return err;
	}

	std::vector<PathSolution> path_solutions;
	err = get_paths_from_graph(graph, src, dst, path_solutions);
	if (err != kOk) {
		return err;
	}

	return path_solution_list_to_path_list(path_solutions, paths, src, dst, topology);
}

} // namespace scion
