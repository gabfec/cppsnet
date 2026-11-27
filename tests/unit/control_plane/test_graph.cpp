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

// Tests of the path building, ported from tests/unit/control_plane/test_graph.c of csnet.

#include "testing.hpp"

#include <cstdint>
#include <memory>
#include <span>
#include <sys/socket.h>
#include <vector>

#include <scion/scion_path.h>

#include "common/as_entry.hpp"
#include "common/path_segment.hpp"
#include "control_plane/graph.hpp"
#include "control_plane/topology.hpp"
#include "data_plane/path.hpp"

namespace
{

// A topology with a single border router reachable via ifid.
scion::Topology make_topology(scion_ia local_ia, scion_ifid ifid)
{
	scion::Topology topo;
	topo.ia = local_ia;
	topo.local_addr_family = SCION_AF_INET;

	scion::BorderRouter br;
	br.ifids.push_back(ifid);
	br.addr.ss_family = AF_INET;
	br.addr_len = sizeof(br.addr);
	topo.border_routers.push_back(br);

	return topo;
}

scion::AsEntry make_as_entry(scion_ia local, std::uint16_t cons_ingress, std::uint16_t cons_egress)
{
	scion::AsEntry entry;
	entry.local = local;
	entry.hop_entry.hop_field.cons_ingress = cons_ingress;
	entry.hop_entry.hop_field.cons_egress = cons_egress;
	entry.hop_entry.hop_field.exp_time = 63;
	entry.hop_entry.ingress_mtu = 1400;
	entry.mtu = 1400;
	return entry;
}

// A CORE segment directly connecting src to dst. build_paths() internally builds the edge from the last as_entries
// slot to the first, so src goes at index 1 and dst at index 0.
scion::PathSegment make_direct_core_segment(scion_ia src, scion_ia dst, std::uint16_t ifid)
{
	scion::PathSegment seg;
	seg.info.timestamp = 1700000000;
	seg.info.segment_id = 1;
	seg.as_entries.push_back(make_as_entry(dst, ifid, 0));
	seg.as_entries.push_back(make_as_entry(src, 0, ifid));
	return seg;
}

scion::Error build(scion_ia src, scion_ia dst, const scion::Topology &topo, const std::vector<scion::PathSegment> &ups,
	const std::vector<scion::PathSegment> &cores, const std::vector<scion::PathSegment> &downs,
	std::vector<std::unique_ptr<scion::Path>> &paths)
{
	return scion::build_paths(src, dst, topo, ups, cores, downs, paths, 0);
}

} // namespace

TEST_CASE("graph: direct_core_path")
{
	const scion_ia src = parse_ia("1-ff00:0:110");
	const scion_ia dst = parse_ia("1-ff00:0:111");
	const scion_ifid ifid = 100;

	const scion::Topology topo = make_topology(src, ifid);
	const std::vector<scion::PathSegment> cores = { make_direct_core_segment(
		src, dst, static_cast<std::uint16_t>(ifid)) };
	std::vector<std::unique_ptr<scion::Path>> paths;

	const scion::Error ret = build(src, dst, topo, {}, cores, {}, paths);

	CHECK(ret == 0);
	REQUIRE(paths.size() == 1);

	const scion::Path &path = *paths[0];
	CHECK(path.src == src);
	CHECK(path.dst == dst);
	CHECK(path.path_type == scion::PathType::Scion);
	CHECK(path.weight == 1);
	REQUIRE(path.metadata != nullptr);
	CHECK(path.metadata->interfaces.size() == 2);
}

// Regression test: hop fields with no interface IDs used to crash with a NULL deref. Such a path is now rejected,
// like any other search that yields no usable path.
TEST_CASE("graph: all_zero_hop_fields")
{
	const scion_ia src = parse_ia("1-ff00:0:110");
	const scion_ia dst = parse_ia("1-ff00:0:111");

	const scion::Topology topo = make_topology(src, 100);
	const std::vector<scion::PathSegment> cores = { make_direct_core_segment(src, dst, 0) };
	std::vector<std::unique_ptr<scion::Path>> paths;

	const scion::Error ret = build(src, dst, topo, {}, cores, {}, paths);

	CHECK(ret == SCION_ERR_NO_PATHS);
	CHECK(paths.empty());
}

// With no segments at all, src never appears in the graph, so the whole call fails with SCION_ERR_NO_PATHS rather
// than just yielding an empty path list.
TEST_CASE("graph: no_segments")
{
	const scion_ia src = parse_ia("1-ff00:0:110");
	const scion_ia dst = parse_ia("1-ff00:0:111");

	const scion::Topology topo = make_topology(src, 100);
	std::vector<std::unique_ptr<scion::Path>> paths;

	const scion::Error ret = build(src, dst, topo, {}, {}, {}, paths);

	CHECK(ret == SCION_ERR_NO_PATHS);
	CHECK(paths.empty());
}

// C++ only: a segment without AS entries is an error (csnet indexed before the start of the array).
TEST_CASE("graph: segment_without_as_entries_is_an_error")
{
	const scion_ia src = parse_ia("1-ff00:0:110");
	const scion::Topology topo = make_topology(src, 100);
	const std::vector<scion::PathSegment> cores = { scion::PathSegment{} };
	std::vector<std::unique_ptr<scion::Path>> paths;

	CHECK(build(src, src, topo, {}, cores, {}, paths) == SCION_ERR_GENERIC);
	CHECK(paths.empty());
}

namespace
{

// up segment: leaf (111) -> core (110), down segment: core (110) -> leaf (112).
// AS entries are in construction order: the core first.
std::pair<scion::PathSegment, scion::PathSegment> up_and_down_segments()
{
	const scion_ia core = parse_ia("1-ff00:0:110");
	const scion_ia leaf_a = parse_ia("1-ff00:0:111");
	const scion_ia leaf_b = parse_ia("1-ff00:0:112");

	scion::PathSegment up;
	up.info = { .timestamp = 1700000000, .segment_id = 7 };
	up.as_entries = { make_as_entry(core, 0, 11), make_as_entry(leaf_a, 21, 0) };

	scion::PathSegment down;
	down.info = { .timestamp = 1700000000, .segment_id = 9 };
	down.as_entries = { make_as_entry(core, 0, 12), make_as_entry(leaf_b, 22, 0) };

	return { up, down };
}

} // namespace

// C++ only: an UP and a DOWN segment combine to one path, with the interfaces, hop fields and info fields in
// forwarding order.
TEST_CASE("graph: up_and_down_path")
{
	const scion_ia leaf_a = parse_ia("1-ff00:0:111");
	const scion_ia leaf_b = parse_ia("1-ff00:0:112");
	const scion_ia core = parse_ia("1-ff00:0:110");
	const scion::Topology topo = make_topology(leaf_a, 21);
	const auto [up, down] = up_and_down_segments();
	std::vector<std::unique_ptr<scion::Path>> paths;

	REQUIRE(build(leaf_a, leaf_b, topo, { up }, {}, { down }, paths) == 0);

	REQUIRE(paths.size() == 1);
	const scion::Path &path = *paths[0];
	CHECK(path.weight == 2);
	REQUIRE(path.metadata != nullptr);
	const scion::PathMetadata &meta = *path.metadata;
	CHECK(meta.mtu == 1400);
	REQUIRE(meta.interfaces.size() == 4);
	const std::uint64_t expected_ids[] = { 21, 11, 12, 22 };
	const scion_ia expected_ias[] = { leaf_a, core, core, leaf_b };
	for (std::size_t i = 0; i < 4; i++) {
		CHECK(meta.interfaces[i].id == expected_ids[i]);
		CHECK(meta.interfaces[i].ia == expected_ias[i]);
	}
	REQUIRE(meta.ases.size() == 3);
	CHECK(meta.ases[0] == leaf_a);
	CHECK(meta.ases[1] == core);
	CHECK(meta.ases[2] == leaf_b);
	CHECK(path.underlay_next_hop.addr_family == SCION_AF_INET);
	CHECK(path.underlay_next_hop.addrlen == sizeof(sockaddr_storage));

	scion::PathFields fields;
	REQUIRE(scion::path_deserialize(path.raw_path, fields) == 0);
	const scion::PathFields *deserialized = &fields;
	CHECK(deserialized->hdr.seg_len == std::array<std::uint8_t, 3>{ 2, 2, 0 });
	REQUIRE(deserialized->num_inf == 2);
	CHECK_FALSE(deserialized->info_fields[0].cons_dir);
	CHECK(deserialized->info_fields[1].cons_dir);
	CHECK(deserialized->info_fields[0].timestamp == 1700000000);
	// Hop fields are in forwarding order: leaf A, core, core, leaf B
	REQUIRE(deserialized->num_hf == 4);
	const std::uint16_t expected_hops[4][2] = { { 21, 0 }, { 0, 11 }, { 0, 12 }, { 22, 0 } };
	for (std::size_t i = 0; i < 4; i++) {
		CHECK(deserialized->hop_fields[i].cons_ingress == expected_hops[i][0]);
		CHECK(deserialized->hop_fields[i].cons_egress == expected_hops[i][1]);
	}
	// expiry: timestamp + (1 + 63) * 86400 / 256
	CHECK(meta.expiry == 1700000000 + 64 * 86400 / 256);
}

// C++ only: the segment ID of an info field is chained with the MACs of the hop fields before the shortcut.
TEST_CASE("graph: segment_id_accumulates_the_macs")
{
	const scion_ia leaf_a = parse_ia("1-ff00:0:111");
	const scion_ia leaf_b = parse_ia("1-ff00:0:112");
	const scion::Topology topo = make_topology(leaf_a, 21);
	auto [up, down] = up_and_down_segments();
	// Up: the core entry (index 0) is before the last entry, which is the only one that is not used
	up.as_entries[0].hop_entry.hop_field.mac = { 0x12, 0x34, 0, 0, 0, 0 };
	down.as_entries[0].hop_entry.hop_field.mac = { 0x56, 0x78, 0, 0, 0, 0 };
	std::vector<std::unique_ptr<scion::Path>> paths;

	REQUIRE(build(leaf_a, leaf_b, topo, { up }, {}, { down }, paths) == 0);

	REQUIRE(paths.size() == 1);
	scion::PathFields fields;
	REQUIRE(scion::path_deserialize(paths[0]->raw_path, fields) == 0);
	const scion::PathFields *deserialized = &fields;
	REQUIRE(deserialized->num_inf == 2);
	// Up segment: the beta of the entries before the last one: segment_id ^ mac(entry 0)
	CHECK(deserialized->info_fields[0].seg_id == (7 ^ 0x1234));
	// Down segment from the core: no entry before the shortcut 0, so the segment ID is kept
	CHECK(deserialized->info_fields[1].seg_id == 9);
}

// C++ only: a peering link between two ASes makes a shorter path (weight 1) than the path through the core (weight 2).
TEST_CASE("graph: peering_path_is_found_and_is_shorter")
{
	// leaf A (111) and leaf B (112) peer. Both are below the core 110.
	const scion_ia core = parse_ia("1-ff00:0:110");
	const scion_ia leaf_a = parse_ia("1-ff00:0:111");
	const scion_ia leaf_b = parse_ia("1-ff00:0:112");
	scion::Topology topo = make_topology(leaf_a, 21);
	topo.border_routers[0].ifids.push_back(31);

	scion::AsEntry a_entry = make_as_entry(leaf_a, 21, 0);
	a_entry.peer_entries.push_back(scion::PeerEntry{
		.hop_field = { .exp_time = 63, .cons_ingress = 31, .cons_egress = 0 },
		.peer = leaf_b,
		.peer_interface = 32,
		.peer_mtu = 1300,
	});
	scion::AsEntry b_entry = make_as_entry(leaf_b, 22, 0);
	b_entry.peer_entries.push_back(scion::PeerEntry{
		.hop_field = { .exp_time = 63, .cons_ingress = 32, .cons_egress = 0 },
		.peer = leaf_a,
		.peer_interface = 31,
		.peer_mtu = 1300,
	});

	scion::PathSegment up;
	up.info = { .timestamp = 1700000000, .segment_id = 7 };
	up.as_entries = { make_as_entry(core, 0, 11), a_entry };
	scion::PathSegment down;
	down.info = { .timestamp = 1700000000, .segment_id = 9 };
	down.as_entries = { make_as_entry(core, 0, 12), b_entry };
	std::vector<std::unique_ptr<scion::Path>> paths;

	REQUIRE(build(leaf_a, leaf_b, topo, { up }, {}, { down }, paths) == 0);

	// The peering path (weight 1) is found; the path through the core (weight 2) is ordered after it.
	REQUIRE(paths.size() == 2);
	CHECK(paths[0]->weight == 1);
	CHECK(paths[1]->weight == 2);
	REQUIRE(paths[0]->metadata != nullptr);
	const scion::PathMetadata &meta = *paths[0]->metadata;
	REQUIRE(meta.interfaces.size() == 2);
	CHECK(meta.interfaces[0].id == 31);
	CHECK(meta.interfaces[1].id == 32);
	CHECK(meta.mtu == 1300);
	scion::PathFields fields;
	REQUIRE(scion::path_deserialize(paths[0]->raw_path, fields) == 0);
	const scion::PathFields *deserialized = &fields;
	REQUIRE(deserialized->num_inf == 2);
	CHECK(deserialized->info_fields[0].peer);
	CHECK(deserialized->info_fields[1].peer);
}

// C++ only: a path through two CORE segments is not valid (a CORE segment may only be followed by a DOWN segment), and
// two paths that use the same interfaces are one path.
TEST_CASE("graph: duplicate_paths_and_invalid_segment_order")
{
	const scion_ia src = parse_ia("1-ff00:0:110");
	const scion_ia dst = parse_ia("1-ff00:0:111");
	const scion_ia other = parse_ia("1-ff00:0:112");
	const scion::Topology topo = make_topology(src, 100);

	SUBCASE("two core segments with the same interfaces are one path")
	{
		const std::vector<scion::PathSegment> cores = { make_direct_core_segment(src, dst, 100),
			make_direct_core_segment(src, dst, 100) };
		std::vector<std::unique_ptr<scion::Path>> paths;
		REQUIRE(build(src, dst, topo, {}, cores, {}, paths) == 0);
		CHECK(paths.size() == 1);
	}

	SUBCASE("core segments with different interfaces are different paths")
	{
		scion::Topology two_routers = make_topology(src, 100);
		two_routers.border_routers[0].ifids.push_back(101);
		const std::vector<scion::PathSegment> cores = { make_direct_core_segment(src, dst, 100),
			make_direct_core_segment(src, dst, 101) };
		std::vector<std::unique_ptr<scion::Path>> paths;
		REQUIRE(build(src, dst, two_routers, {}, cores, {}, paths) == 0);
		CHECK(paths.size() == 2);
	}

	SUBCASE("a core segment cannot follow a core segment")
	{
		const std::vector<scion::PathSegment> cores = { make_direct_core_segment(src, other, 100),
			make_direct_core_segment(other, dst, 101) };
		std::vector<std::unique_ptr<scion::Path>> paths;
		CHECK(build(src, dst, topo, {}, cores, {}, paths) == SCION_ERR_NO_PATHS);
		CHECK(paths.empty());
	}
}

// C++ only: the first interface must be served by a border router of the topology, otherwise the path is dropped.
TEST_CASE("graph: no_border_router_for_the_first_interface")
{
	const scion_ia src = parse_ia("1-ff00:0:110");
	const scion_ia dst = parse_ia("1-ff00:0:111");
	// The router serves the interface 5, the path leaves at 100
	const scion::Topology topo = make_topology(src, 5);
	const std::vector<scion::PathSegment> cores = { make_direct_core_segment(src, dst, 100) };
	std::vector<std::unique_ptr<scion::Path>> paths;

	CHECK(build(src, dst, topo, {}, cores, {}, paths) == SCION_ERR_NO_PATHS);
	CHECK(paths.empty());
}
