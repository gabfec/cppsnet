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

// Tests of the collection of the path metadata, ported from tests/unit/control_plane/test_path_metadata.c of csnet.

#include <fcntl.h>
#include <unistd.h>

#include "testing.hpp"

#include <cmath>
#include <cstdint>
#include <string>
#include <vector>

#include <scion/scion_path.h>

#include "common/as_entry.hpp"
#include "control_plane/path_metadata.hpp"

namespace
{

scion_path_interface make_interface(scion_ia ia, scion_ifid id)
{
	return { .id = id, .ia = ia };
}

// An AS entry with no static info extension.
scion::AsEntry make_as_entry(scion_ia local, scion_ifid cons_egress)
{
	scion::AsEntry entry;
	entry.local = local;
	entry.hop_entry.hop_field.cons_egress = static_cast<std::uint16_t>(cons_egress);
	entry.mtu = 1400;
	return entry;
}

// The pointers of the AS entries as the collection of the metadata takes them.
std::vector<const scion::AsEntry *> pointers(const std::vector<scion::AsEntry> &entries)
{
	std::vector<const scion::AsEntry *> result;
	for (const scion::AsEntry &entry : entries) {
		result.push_back(&entry);
	}
	return result;
}

} // namespace

TEST_CASE("path_metadata: minimal")
{
	const scion_ia as1 = parse_ia("1-ff00:0:110");
	const scion_ia as2 = parse_ia("1-ff00:0:111");
	const scion_ia as3 = parse_ia("1-ff00:0:112");

	const std::vector<scion_path_interface> interfaces = { make_interface(as1, 100), make_interface(as2, 101),
		make_interface(as2, 102), make_interface(as3, 103) };

	const std::vector<scion::AsEntry> as_entries = { make_as_entry(as1, 100), make_as_entry(as2, 102),
		make_as_entry(as3, 0) };
	const auto entry_pointers = pointers(as_entries);

	const scion::PathMetadata metadata = scion::path_metadata_collect(interfaces, entry_pointers, 1400, 1700000000);

	CHECK(metadata.mtu == 1400);
	CHECK(metadata.expiry == 1700000000);

	REQUIRE(metadata.interfaces.size() == 4);
	CHECK((metadata.interfaces[0].ia == as1 && metadata.interfaces[0].id == 100));
	CHECK((metadata.interfaces[3].ia == as3 && metadata.interfaces[3].id == 103));

	REQUIRE(metadata.ases.size() == 3);
	CHECK(metadata.ases[0] == as1);
	CHECK(metadata.ases[1] == as2);
	CHECK(metadata.ases[2] == as3);

	// No AS entry has a static info extension, so every collected value reports "unset".
	REQUIRE(metadata.latencies.size() == metadata.interfaces.size() - 1);
	REQUIRE(metadata.bandwidths.size() == metadata.interfaces.size() - 1);
	for (std::size_t i = 0; i < metadata.interfaces.size() - 1; i++) {
		CHECK(SCION_PATH_METADATA_LATENCY_IS_UNSET(metadata.latencies[i]));
		CHECK(SCION_PATH_METADATA_BANDWIDTH_IS_UNSET(metadata.bandwidths[i]));
	}
	REQUIRE(metadata.link_types.size() == metadata.interfaces.size() / 2);
	for (std::size_t i = 0; i < metadata.interfaces.size() / 2; i++) {
		CHECK(metadata.link_types[i] == SCION_LINK_TYPE_UNSPECIFIED);
	}
	REQUIRE(metadata.internal_hops.size() == 1);
	CHECK(metadata.internal_hops[0] == 0);
	REQUIRE(metadata.notes.size() == metadata.ases.size());
	for (std::size_t i = 0; i < metadata.ases.size(); i++) {
		CHECK(metadata.notes[i].empty());
	}
	REQUIRE(metadata.geo.size() == metadata.interfaces.size());
	for (const scion::GeoCoordinates &geo : metadata.geo) {
		CHECK(std::isnan(geo.latitude));
		CHECK(std::isnan(geo.longitude));
		CHECK_FALSE(geo.address.has_value());
	}
}

// AS2 (the middle AS, spanning interfaces[1..2]) sets latency, bandwidth, geo, link type, internal hops, and a
// note. Verify each ends up at the right index, and everywhere else stays unset.
//
//   interfaces:   [0]100      [1]101   [2]102      [3]103
//                  AS1 <------------>   <------------> AS3
//                            AS2 (101 ingress, 102 egress)
//
//   link_types[0] = 100-101 (AS1-AS2)     link_types[1] = 102-103 (AS2-AS3)
//   internal_hops[0] = 101-102 (within AS2, where latency/bandwidth are set too)
TEST_CASE("path_metadata: static_info")
{
	const scion_ia as1 = parse_ia("1-ff00:0:110");
	const scion_ia as2 = parse_ia("1-ff00:0:111");
	const scion_ia as3 = parse_ia("1-ff00:0:112");

	const std::vector<scion_path_interface> interfaces = { make_interface(as1, 100), make_interface(as2, 101),
		make_interface(as2, 102), make_interface(as3, 103) };

	scion::AsEntry as2_entry = make_as_entry(as2, 102);
	scion::StaticInfoExtension &si = as2_entry.extensions.static_info;

	// Latency/bandwidth/internal_hops between AS2's own ingress (101) and egress (102) interfaces: keyed by the
	// "other" (ingress) interface.
	const std::uint64_t ingress_ifid = 101;

	si.latency.intra[ingress_ifid] = timeval{ .tv_sec = 0, .tv_usec = 5000 };
	si.bandwidth.intra[ingress_ifid] = 1000;
	si.internal_hops[ingress_ifid] = 3;

	// Geo is keyed by the interface's own id: report it for AS2's egress interface (102).
	const std::uint64_t egress_ifid = 102;
	si.geo[egress_ifid] = scion::GeoCoordinates{ .latitude = 47.37f, .longitude = 8.55f, .address = std::nullopt };

	// Link type is keyed by the interface's own id too, and resolved against its AS1-facing partner (100) to fill
	// link_types[0].
	si.link_type[ingress_ifid] = SCION_LINK_TYPE_DIRECT;

	si.note = "hello from AS2";

	const std::vector<scion::AsEntry> as_entries = { make_as_entry(as1, 100), as2_entry, make_as_entry(as3, 0) };
	const auto entry_pointers = pointers(as_entries);

	const scion::PathMetadata metadata = scion::path_metadata_collect(interfaces, entry_pointers, 1400, 1700000000);

	// Only AS2's intra latency (keyed by its ingress ifid 101) was set above, which covers the AS2-internal
	// 101-102 hop, i.e. latencies[1]. AS1 and AS3 set nothing, so latencies[0] (AS1-AS2) and latencies[2]
	// (AS2-AS3) stay unset.
	REQUIRE(metadata.latencies.size() == 3);
	CHECK(SCION_PATH_METADATA_LATENCY_IS_UNSET(metadata.latencies[0]));
	CHECK_FALSE(SCION_PATH_METADATA_LATENCY_IS_UNSET(metadata.latencies[1]));
	CHECK(metadata.latencies[1].tv_usec == 5000);
	CHECK(SCION_PATH_METADATA_LATENCY_IS_UNSET(metadata.latencies[2]));

	REQUIRE(metadata.bandwidths.size() == 3);
	CHECK(SCION_PATH_METADATA_BANDWIDTH_IS_UNSET(metadata.bandwidths[0]));
	CHECK(metadata.bandwidths[1] == 1000);
	CHECK(SCION_PATH_METADATA_BANDWIDTH_IS_UNSET(metadata.bandwidths[2]));

	REQUIRE(metadata.internal_hops.size() == 1);
	CHECK(metadata.internal_hops[0] == 3);

	REQUIRE(metadata.geo.size() == 4);
	CHECK(metadata.geo[2].latitude == 47.37f);
	CHECK(metadata.geo[2].longitude == 8.55f);
	CHECK((std::isnan(metadata.geo[0].latitude) && std::isnan(metadata.geo[0].longitude)
		   && !metadata.geo[0].address.has_value()));

	REQUIRE(metadata.link_types.size() == 2);
	CHECK(metadata.link_types[0] == SCION_LINK_TYPE_DIRECT);
	CHECK(metadata.link_types[1] == SCION_LINK_TYPE_UNSPECIFIED);

	REQUIRE(metadata.notes.size() == 3);
	CHECK(metadata.notes[1] == "hello from AS2");
	CHECK(metadata.notes[0].empty());
}

// A duplicate note from the same AS is not repeated, but distinct notes from the same AS are joined with a newline.
TEST_CASE("path_metadata: notes_merge_and_dedup")
{
	const scion_ia as1 = parse_ia("1-ff00:0:110");
	const scion_ia as2 = parse_ia("1-ff00:0:111");

	const std::vector<scion_path_interface> interfaces = { make_interface(as1, 10), make_interface(as2, 11) };

	scion::AsEntry foo = make_as_entry(as1, 10);
	foo.extensions.static_info.note = "foo";
	scion::AsEntry foo_dup = make_as_entry(as1, 10);
	foo_dup.extensions.static_info.note = "foo";
	scion::AsEntry bar = make_as_entry(as1, 10);
	bar.extensions.static_info.note = "bar";

	const std::vector<scion::AsEntry> as_entries = { foo, foo_dup, bar };
	const auto entry_pointers = pointers(as_entries);

	const scion::PathMetadata metadata = scion::path_metadata_collect(interfaces, entry_pointers, 1400, 1700000000);

	REQUIRE(metadata.notes.size() == 2);
	CHECK(metadata.notes[0] == "foo\nbar");
	CHECK(metadata.notes[1].empty());
}

// C++ only: of two values for the same hop, the larger one is kept (latency, bandwidth, internal hops), and the hop
// is found from either of its two interfaces (the key does not depend on the order).
TEST_CASE("path_metadata: hop_values_keep_the_maximum")
{
	const scion_ia as1 = parse_ia("1-ff00:0:110");
	const scion_ia as2 = parse_ia("1-ff00:0:111");
	const scion_ia as3 = parse_ia("1-ff00:0:112");

	const std::vector<scion_path_interface> interfaces = { make_interface(as1, 100), make_interface(as2, 101),
		make_interface(as2, 102), make_interface(as3, 103) };

	// Two entries of AS2 (a path can use an AS twice) with different values for the hop 101-102
	scion::AsEntry first = make_as_entry(as2, 102);
	first.extensions.static_info.latency.intra[101] = timeval{ .tv_sec = 0, .tv_usec = 5000 };
	first.extensions.static_info.bandwidth.intra[101] = 700;
	first.extensions.static_info.internal_hops[101] = 2;
	scion::AsEntry second = make_as_entry(as2, 102);
	second.extensions.static_info.latency.intra[101] = timeval{ .tv_sec = 1, .tv_usec = 20 };
	second.extensions.static_info.bandwidth.intra[101] = 900;
	second.extensions.static_info.internal_hops[101] = 1;

	const std::vector<scion::AsEntry> as_entries = { first, second };
	const auto entry_pointers = pointers(as_entries);

	const scion::PathMetadata metadata = scion::path_metadata_collect(interfaces, entry_pointers, 1400, 1700000000);

	CHECK(metadata.latencies[1].tv_sec == 1);
	CHECK(metadata.latencies[1].tv_usec == 20);
	CHECK(metadata.bandwidths[1] == 900);
	CHECK(metadata.internal_hops[0] == 2);
}

// C++ only: the latency and the bandwidth between the local and the remote peer interface (the "inter" maps) are
// found through the interface at the other end of the link.
TEST_CASE("path_metadata: inter_values")
{
	const scion_ia as1 = parse_ia("1-ff00:0:110");
	const scion_ia as2 = parse_ia("1-ff00:0:111");

	const std::vector<scion_path_interface> interfaces = { make_interface(as1, 100), make_interface(as2, 101) };

	scion::AsEntry entry = make_as_entry(as1, 100);
	entry.extensions.static_info.latency.inter[100] = timeval{ .tv_sec = 0, .tv_usec = 1500 };
	entry.extensions.static_info.bandwidth.inter[100] = 4200;
	// An interface that is not on the path is ignored
	entry.extensions.static_info.latency.inter[999] = timeval{ .tv_sec = 7, .tv_usec = 0 };

	const std::vector<scion::AsEntry> as_entries = { entry };
	const auto entry_pointers = pointers(as_entries);

	const scion::PathMetadata metadata = scion::path_metadata_collect(interfaces, entry_pointers, 1400, 1700000000);

	REQUIRE(metadata.latencies.size() == 1);
	CHECK(metadata.latencies[0].tv_sec == 0);
	CHECK(metadata.latencies[0].tv_usec == 1500);
	CHECK(metadata.bandwidths[0] == 4200);
	CHECK(metadata.internal_hops.empty());
}

// C++ only: different link types for the same link are a conflict, which gives the link type unspecified.
TEST_CASE("path_metadata: link_type_conflict")
{
	const scion_ia as1 = parse_ia("1-ff00:0:110");
	const scion_ia as2 = parse_ia("1-ff00:0:111");

	const std::vector<scion_path_interface> interfaces = { make_interface(as1, 100), make_interface(as2, 101) };

	SUBCASE("the same link type from both sides")
	{
		scion::AsEntry a = make_as_entry(as1, 100);
		a.extensions.static_info.link_type[100] = SCION_LINK_TYPE_MULTI_HOP;
		scion::AsEntry b = make_as_entry(as2, 0);
		b.extensions.static_info.link_type[101] = SCION_LINK_TYPE_MULTI_HOP;
		const std::vector<scion::AsEntry> as_entries = { a, b };
		const auto entry_pointers = pointers(as_entries);

		const scion::PathMetadata metadata = scion::path_metadata_collect(interfaces, entry_pointers, 1400, 0);
		REQUIRE(metadata.link_types.size() == 1);
		CHECK(metadata.link_types[0] == SCION_LINK_TYPE_MULTI_HOP);
	}

	SUBCASE("different link types")
	{
		scion::AsEntry a = make_as_entry(as1, 100);
		a.extensions.static_info.link_type[100] = SCION_LINK_TYPE_MULTI_HOP;
		scion::AsEntry b = make_as_entry(as2, 0);
		b.extensions.static_info.link_type[101] = SCION_LINK_TYPE_OPEN_NET;
		const std::vector<scion::AsEntry> as_entries = { a, b };
		const auto entry_pointers = pointers(as_entries);

		const scion::PathMetadata metadata = scion::path_metadata_collect(interfaces, entry_pointers, 1400, 0);
		REQUIRE(metadata.link_types.size() == 1);
		CHECK(metadata.link_types[0] == SCION_LINK_TYPE_UNSPECIFIED);
	}
}

// C++ only: the geo address is kept.
TEST_CASE("path_metadata: geo_address")
{
	const scion_ia as1 = parse_ia("1-ff00:0:110");
	const scion_ia as2 = parse_ia("1-ff00:0:111");

	const std::vector<scion_path_interface> interfaces = { make_interface(as1, 100), make_interface(as2, 101) };

	scion::AsEntry entry = make_as_entry(as1, 100);
	entry.extensions.static_info.geo[100] = scion::GeoCoordinates{
		.latitude = 1.5f, .longitude = -2.5f, .address = "Zurich"
	};
	const std::vector<scion::AsEntry> as_entries = { entry };
	const auto entry_pointers = pointers(as_entries);

	const scion::PathMetadata metadata = scion::path_metadata_collect(interfaces, entry_pointers, 1400, 0);

	REQUIRE(metadata.geo.size() == 2);
	CHECK(metadata.geo[0].latitude == 1.5f);
	CHECK(metadata.geo[0].longitude == -2.5f);
	REQUIRE(metadata.geo[0].address.has_value());
	CHECK(*metadata.geo[0].address == "Zurich");
	CHECK_FALSE(metadata.geo[1].address.has_value());
}

// C++ only: the C view has the lengths and the values of the vectors, and null pointers for the arrays that are empty.
TEST_CASE("path_metadata: c_view")
{
	const scion_ia as1 = parse_ia("1-ff00:0:110");
	const scion_ia as2 = parse_ia("1-ff00:0:111");
	const scion_ia as3 = parse_ia("1-ff00:0:112");

	const std::vector<scion_path_interface> interfaces = { make_interface(as1, 100), make_interface(as2, 101),
		make_interface(as2, 102), make_interface(as3, 103) };

	scion::AsEntry as2_entry = make_as_entry(as2, 102);
	as2_entry.extensions.static_info.note = "note";
	as2_entry.extensions.static_info.geo[102] = scion::GeoCoordinates{
		.latitude = 3.0f, .longitude = 4.0f, .address = "somewhere"
	};
	const std::vector<scion::AsEntry> as_entries = { make_as_entry(as1, 100), as2_entry, make_as_entry(as3, 0) };
	const auto entry_pointers = pointers(as_entries);

	const scion::PathMetadata metadata = scion::path_metadata_collect(interfaces, entry_pointers, 1400, 1700000000);
	const scion_path_metadata *view = metadata.c_view();
	REQUIRE(view != nullptr);

	// The view is cached
	CHECK(metadata.c_view() == view);

	CHECK(view->ases_len == 3);
	CHECK(view->ases[1] == as2);
	CHECK(view->interfaces_len == 4);
	CHECK(view->interfaces[2].id == 102);
	CHECK(view->mtu == 1400);
	CHECK(view->expiry == 1700000000);
	CHECK(view->latencies != nullptr);
	CHECK(SCION_PATH_METADATA_LATENCY_IS_UNSET(view->latencies[0]));
	CHECK(view->bandwidths != nullptr);
	REQUIRE(view->geo != nullptr);
	CHECK(view->geo[2].latitude == 3.0f);
	REQUIRE(view->geo[2].address != nullptr);
	CHECK(std::string(view->geo[2].address) == "somewhere");
	CHECK(view->geo[0].address == nullptr);
	CHECK(view->link_types != nullptr);
	CHECK(view->internal_hops != nullptr);
	REQUIRE(view->notes != nullptr);
	CHECK(std::string(view->notes[1]) == "note");
	CHECK(std::string(view->notes[0]).empty());

	// Empty metadata has no arrays
	const scion::PathMetadata empty;
	const scion_path_metadata *empty_view = empty.c_view();
	REQUIRE(empty_view != nullptr);
	CHECK(empty_view->ases == nullptr);
	CHECK(empty_view->interfaces == nullptr);
	CHECK(empty_view->latencies == nullptr);
	CHECK(empty_view->bandwidths == nullptr);
	CHECK(empty_view->geo == nullptr);
	CHECK(empty_view->link_types == nullptr);
	CHECK(empty_view->internal_hops == nullptr);
	CHECK(empty_view->notes == nullptr);
	CHECK(empty_view->ases_len == 0);
}

// C++ only: a copy has the same values and its own view; moving keeps the view valid.
TEST_CASE("path_metadata: copy_and_move")
{
	const scion_ia as1 = parse_ia("1-ff00:0:110");
	const scion_ia as2 = parse_ia("1-ff00:0:111");

	const std::vector<scion_path_interface> interfaces = { make_interface(as1, 100), make_interface(as2, 101) };
	scion::AsEntry entry = make_as_entry(as1, 100);
	entry.extensions.static_info.note = "a note";
	const std::vector<scion::AsEntry> as_entries = { entry };
	const auto entry_pointers = pointers(as_entries);

	scion::PathMetadata original = scion::path_metadata_collect(interfaces, entry_pointers, 1280, 42);
	const scion_path_metadata *original_view = original.c_view();

	scion::PathMetadata copy(original);
	const scion_path_metadata *copy_view = copy.c_view();
	CHECK(copy_view != original_view);
	CHECK(copy_view->interfaces != original_view->interfaces);
	CHECK(copy_view->mtu == 1280);
	CHECK(std::string(copy_view->notes[0]) == "a note");

	scion::PathMetadata assigned;
	assigned = original;
	CHECK(assigned.interfaces.size() == 2);
	CHECK(assigned.c_view()->interfaces != original_view->interfaces);

	// The buffers move with the vectors, so the pointers of the view stay valid
	scion::PathMetadata moved(std::move(original));
	CHECK(moved.c_view() == original_view);
	CHECK(std::string(original_view->notes[0]) == "a note");
}

// C++ only: the printing of metadata does not crash for collected metadata and for no metadata.
TEST_CASE("path_metadata: print")
{
	const scion_ia as1 = parse_ia("1-ff00:0:110");
	const scion_ia as2 = parse_ia("1-ff00:0:111");
	const scion_ia as3 = parse_ia("1-ff00:0:112");

	const std::vector<scion_path_interface> interfaces = { make_interface(as1, 100), make_interface(as2, 101),
		make_interface(as2, 102), make_interface(as3, 103) };
	scion::AsEntry as2_entry = make_as_entry(as2, 102);
	as2_entry.extensions.static_info.latency.intra[101] = timeval{ .tv_sec = 0, .tv_usec = 5000 };
	as2_entry.extensions.static_info.note = "note";
	const std::vector<scion::AsEntry> as_entries = { make_as_entry(as1, 100), as2_entry, make_as_entry(as3, 0) };
	const auto entry_pointers = pointers(as_entries);
	const scion::PathMetadata metadata = scion::path_metadata_collect(interfaces, entry_pointers, 1400, 1700000000);

	const scion::PathMetadata empty;

	// The function prints to stdout: discard the output so that it does not clutter the test log.
	fflush(stdout);
	const int saved_stdout = dup(STDOUT_FILENO);
	const int null_fd = open("/dev/null", O_WRONLY);
	REQUIRE(saved_stdout != -1);
	REQUIRE(null_fd != -1);
	dup2(null_fd, STDOUT_FILENO);
	close(null_fd);

	scion::path_metadata_print(&metadata);
	scion::path_metadata_print(nullptr);
	scion::path_metadata_print(&empty);

	fflush(stdout);
	dup2(saved_stdout, STDOUT_FILENO);
	close(saved_stdout);
}
