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

#include <array>
#include <cstdint>
#include <cstring>
#include <vector>

#include "common/hop_field.hpp"
#include "common/info_field.hpp"
#include "data_plane/path.hpp"
#include "scion/scion.h"
#include "scion/scion_path.h"
#include "testing.hpp"

using namespace scion;

namespace
{

// clang-format off
const std::uint8_t serialized_path[] = {
	0x00, 0x00, 0x20, 0x82, 0x00, 0x00, 0x36, 0x72,
	0x67, 0x37, 0x5e, 0xfc, 0x00, 0x00, 0x6d, 0x1d,
	0x67, 0x37, 0x5e, 0xb3, 0x01, 0x00, 0xf9, 0x5f,
	0x67, 0x37, 0x5e, 0xae, 0x00, 0x3f, 0x00, 0x02,
	0x00, 0x00, 0x87, 0x2d, 0x92, 0x63, 0xd1, 0x97,
	0x00, 0x3f, 0x00, 0x00, 0x01, 0xf4, 0xae, 0xe2,
	0x32, 0xfe, 0xe4, 0xdf, 0x00, 0x3f, 0x01, 0xf6,
	0x00, 0x00, 0x31, 0x76, 0xc2, 0x99, 0x18, 0xf2,
	0x00, 0x3f, 0x00, 0x00, 0x00, 0x03, 0xe1, 0x00,
	0x16, 0xdf, 0xd5, 0x4b, 0x00, 0x3f, 0x00, 0x00,
	0x00, 0x04, 0x25, 0x66, 0x37, 0x02, 0x8d, 0xda,
	0x00, 0x3f, 0x00, 0x03, 0x00, 0x00, 0x2c, 0xad,
	0xf3, 0x51, 0xb8, 0xbd,
};
// clang-format on

// The path of the serialization tests: path from AS 221 to AS 121 in the test topology
PathMetaHdr test_meta_hdr()
{
	PathMetaHdr hdr;
	hdr.curr_inf = 0;
	hdr.curr_hf = 0;
	hdr.seg_len = { 2, 2, 2 };
	return hdr;
}

std::vector<InfoField> test_info_fields()
{
	std::vector<InfoField> info_fields(3);

	info_fields[0].peer = false;
	info_fields[0].cons_dir = false;
	info_fields[0].seg_id = 0x3672;
	info_fields[0].timestamp = 0x67375efc;

	info_fields[1].peer = false;
	info_fields[1].cons_dir = false;
	info_fields[1].seg_id = 0x6d1d;
	info_fields[1].timestamp = 0x67375eb3;

	info_fields[2].peer = false;
	info_fields[2].cons_dir = true;
	info_fields[2].seg_id = 0xf95f;
	info_fields[2].timestamp = 0x67375eae;
	return info_fields;
}

HopField make_hop(std::uint16_t ingress, std::uint16_t egress, std::array<std::uint8_t, kMacLen> mac)
{
	HopField hop_field;
	hop_field.ingress_router_alert = false;
	hop_field.egress_router_alert = false;
	hop_field.exp_time = 63;
	hop_field.cons_ingress = ingress;
	hop_field.cons_egress = egress;
	hop_field.mac = mac;
	return hop_field;
}

std::vector<HopField> test_hop_fields()
{
	return {
		make_hop(2, 0, { 0x87, 0x2d, 0x92, 0x63, 0xd1, 0x97 }),
		make_hop(0, 500, { 0xae, 0xe2, 0x32, 0xfe, 0xe4, 0xdf }),
		make_hop(502, 0, { 0x31, 0x76, 0xc2, 0x99, 0x18, 0xf2 }),
		make_hop(0, 3, { 0xe1, 0x00, 0x16, 0xdf, 0xd5, 0x4b }),
		make_hop(0, 4, { 0x25, 0x66, 0x37, 0x02, 0x8d, 0xda }),
		make_hop(3, 0, { 0x2c, 0xad, 0xf3, 0x51, 0xb8, 0xbd }),
	};
}

} // namespace

TEST_CASE("path: init_raw_path")
{
	const PathMetaHdr hdr = test_meta_hdr();
	const auto info_fields = test_info_fields();
	const auto hop_fields = test_hop_fields();

	const auto raw_path = path_raw_init(hdr, info_fields, hop_fields);

	REQUIRE(raw_path.has_value());
	REQUIRE(raw_path->size() == sizeof(serialized_path));
	CHECK(std::memcmp(raw_path->data(), serialized_path, raw_path->size()) == 0);
}

TEST_CASE("path: reverse_path")
{
	// clang-format off
	// Path from AS 222 to AS 133
	PathRaw raw_path = {
		0x8a, 0x00, 0x31, 0x04, 0x00, 0x00, 0xbc, 0xa0,
		0x67, 0x3c, 0x94, 0x2c, 0x00, 0x00, 0x1d, 0x45,
		0x67, 0x3c, 0x94, 0x2a, 0x01, 0x00, 0xa8, 0x81,
		0x67, 0x3c, 0x94, 0x24, 0x00, 0x3f, 0x01, 0x2d,
		0x00, 0x00, 0x52, 0xec, 0x27, 0xb3, 0x93, 0x97,
		0x00, 0x3f, 0x00, 0x07, 0x00, 0x04, 0x1c, 0xe0,
		0xb5, 0xd5, 0x20, 0xe0, 0x00, 0x3f, 0x00, 0x00,
		0x01, 0xc3, 0xb4, 0xf1, 0xbd, 0xd5, 0xf7, 0xa7,
		0x00, 0x3f, 0x01, 0xc2, 0x00, 0x00, 0x27, 0xdb,
		0xf5, 0xaa, 0xc9, 0x74, 0x00, 0x3f, 0x01, 0xf6,
		0x01, 0xf7, 0x8b, 0xf1, 0x12, 0x69, 0xa4, 0xd1,
		0x00, 0x3f, 0x00, 0x01, 0x00, 0x03, 0xc9, 0x98,
		0x08, 0x95, 0xd8, 0x17, 0x00, 0x3f, 0x00, 0x00,
		0x00, 0x69, 0x4c, 0x02, 0x3b, 0xd3, 0x7b, 0xc3,
		0x00, 0x3f, 0x00, 0x00, 0x00, 0x6f, 0x3d, 0x29,
		0x57, 0xdd, 0xce, 0x40, 0x00, 0x3f, 0x01, 0xdf,
		0x01, 0xde, 0x90, 0x83, 0x9b, 0xd1, 0x33, 0x97,
		0x00, 0x3f, 0x00, 0x02, 0x00, 0x01, 0x02, 0x15,
		0xf3, 0x9f, 0x69, 0x22, 0x00, 0x3f, 0x00, 0x02,
		0x00, 0x00, 0x7b, 0x26, 0x93, 0x71, 0x4f, 0x5b,
	};

	// Path reversed by Go code, now from AS 133 to AS 222
	const PathRaw test_buf = {
		0x00, 0x00, 0x41, 0x03, 0x00, 0x00, 0xa8, 0x81,
		0x67, 0x3c, 0x94, 0x24, 0x01, 0x00, 0x1d, 0x45,
		0x67, 0x3c, 0x94, 0x2a, 0x01, 0x00, 0xbc, 0xa0,
		0x67, 0x3c, 0x94, 0x2c, 0x00, 0x3f, 0x00, 0x02,
		0x00, 0x00, 0x7b, 0x26, 0x93, 0x71, 0x4f, 0x5b,
		0x00, 0x3f, 0x00, 0x02, 0x00, 0x01, 0x02, 0x15,
		0xf3, 0x9f, 0x69, 0x22, 0x00, 0x3f, 0x01, 0xdf,
		0x01, 0xde, 0x90, 0x83, 0x9b, 0xd1, 0x33, 0x97,
		0x00, 0x3f, 0x00, 0x00, 0x00, 0x6f, 0x3d, 0x29,
		0x57, 0xdd, 0xce, 0x40, 0x00, 0x3f, 0x00, 0x00,
		0x00, 0x69, 0x4c, 0x02, 0x3b, 0xd3, 0x7b, 0xc3,
		0x00, 0x3f, 0x00, 0x01, 0x00, 0x03, 0xc9, 0x98,
		0x08, 0x95, 0xd8, 0x17, 0x00, 0x3f, 0x01, 0xf6,
		0x01, 0xf7, 0x8b, 0xf1, 0x12, 0x69, 0xa4, 0xd1,
		0x00, 0x3f, 0x01, 0xc2, 0x00, 0x00, 0x27, 0xdb,
		0xf5, 0xaa, 0xc9, 0x74, 0x00, 0x3f, 0x00, 0x00,
		0x01, 0xc3, 0xb4, 0xf1, 0xbd, 0xd5, 0xf7, 0xa7,
		0x00, 0x3f, 0x00, 0x07, 0x00, 0x04, 0x1c, 0xe0,
		0xb5, 0xd5, 0x20, 0xe0, 0x00, 0x3f, 0x01, 0x2d,
		0x00, 0x00, 0x52, 0xec, 0x27, 0xb3, 0x93, 0x97,
	};
	// clang-format on

	const int ret = path_raw_reverse(raw_path);
	CHECK(ret >= 0);

	CHECK(raw_path == test_buf);
}

namespace
{

// A path of the given type with a raw path of raw_length bytes (zeros after the meta header) that is too short.
void assert_reverse_rejects_raw_path(const PathMetaHdr &hdr, std::size_t raw_length)
{
	Path path;
	path.path_type = PathType::Scion;
	path.raw_path.assign(raw_length, 0);
	if (raw_length >= kMetaLen) {
		path_meta_hdr_serialize(std::span<std::uint8_t, kMetaLen>(path.raw_path.data(), kMetaLen), hdr);
	}

	CHECK(scion_path_reverse(&path) == SCION_ERR_NOT_ENOUGH_DATA);
}

} // namespace

TEST_CASE("path: reverse_path_shorter_than_meta_hdr")
{
	const PathMetaHdr hdr;
	assert_reverse_rejects_raw_path(hdr, kMetaLen - 1);
}

TEST_CASE("path: reverse_path_missing_info_fields")
{
	// One segment with two hop fields, but only the meta header is present.
	PathMetaHdr hdr;
	hdr.seg_len = { 2, 0, 0 };
	assert_reverse_rejects_raw_path(hdr, kMetaLen);
}

TEST_CASE("path: reverse_path_missing_hop_fields")
{
	// One segment with two hop fields, but the second hop field is cut short.
	PathMetaHdr hdr;
	hdr.seg_len = { 2, 0, 0 };
	assert_reverse_rejects_raw_path(hdr, kMetaLen + kInfoLen + 2 * kHopLen - 1);
}

TEST_CASE("path: meta_hdr_init")
{
	PathMetaHdr hdr;
	hdr.curr_inf = 1;
	hdr.curr_hf = 2;
	hdr.seg_len = { 3, 4, 5 };
	hdr = path_meta_hdr_init();

	CHECK(hdr.curr_inf == 0);
	CHECK(hdr.curr_hf == 0);
	CHECK(hdr.seg_len[0] == 0);
	CHECK(hdr.seg_len[1] == 0);
	CHECK(hdr.seg_len[2] == 0);
}

TEST_CASE("path: meta_hdr_round_trip_extremes")
{
	PathMetaHdr hdr;
	hdr.curr_inf = 3;
	hdr.curr_hf = 63;
	hdr.seg_len = { 63, 63, 63 };

	std::array<std::uint8_t, kMetaLen> buf;
	path_meta_hdr_serialize(buf, hdr);

	const PathMetaHdr parsed = path_meta_hdr_deserialize(buf);
	CHECK(parsed.curr_inf == 3);
	CHECK(parsed.curr_hf == 63);
	CHECK(parsed.seg_len[0] == 63);
	CHECK(parsed.seg_len[1] == 63);
	CHECK(parsed.seg_len[2] == 63);
	CHECK(parsed == hdr);
}

TEST_CASE("path: deserialize_path_inconsistent_segment_lengths")
{
	PathMetaHdr hdr;
	hdr.seg_len = { 1, 0, 2 };

	std::array<std::uint8_t, kMetaLen> buf;
	path_meta_hdr_serialize(buf, hdr);

	PathFields fields;
	CHECK(path_deserialize(buf, fields) == SCION_ERR_META_HDR_INVALID);
}

// A path has at most kMaxHops hop fields, although the segment lengths could announce more.
TEST_CASE("path: deserialize_path_too_many_hops")
{
	PathMetaHdr hdr;
	hdr.seg_len = { 63, 2, 0 };

	std::vector<std::uint8_t> buf(kMetaLen + 2 * kInfoLen + 65 * kHopLen, 0);
	path_meta_hdr_serialize(std::span<std::uint8_t, kMetaLen>(buf.data(), kMetaLen), hdr);

	PathFields fields;
	CHECK(path_deserialize(buf, fields) == SCION_ERR_META_HDR_INVALID);
}

TEST_CASE("path: path_get_numhops")
{
	Path empty;
	empty.path_type = PathType::Empty;
	CHECK(scion_path_get_numhops(&empty) == 0);

	Path path;
	path.path_type = PathType::Scion;
	path.metadata = std::make_unique<PathMetadata>();
	path.metadata->interfaces.resize(6);
	CHECK(scion_path_get_numhops(&path) == 4);
}

TEST_CASE("path: reverse_empty_path")
{
	Path path;
	path.src = 1;
	path.dst = 2;
	path.path_type = PathType::Empty;

	CHECK(scion_path_reverse(&path) == 0);

	CHECK(path.src == 2);
	CHECK(path.dst == 1);
}

TEST_CASE("path: reverse_unknown_path_type")
{
	Path path;
	path.path_type = static_cast<PathType>(5);

	CHECK(scion_path_reverse(&path) == SCION_ERR_PATH_TYPE_INVALID);
}

TEST_CASE("path: serialize_meta_hdr")
{
	PathMetaHdr hdr;
	hdr.curr_inf = 2;
	hdr.curr_hf = 7;
	hdr.seg_len = { 3, 3, 4 };

	std::array<std::uint8_t, kMetaLen> buf;
	path_meta_hdr_serialize(buf, hdr);

	const std::array<std::uint8_t, kMetaLen> test_buf = { 0x87, 0x00, 0x30, 0xc4 };

	CHECK(buf == test_buf);
}

TEST_CASE("path: deserialize_meta_hdr")
{
	const std::array<std::uint8_t, kMetaLen> buf = { 0x87, 0x00, 0x30, 0xc4 };

	const PathMetaHdr hdr = path_meta_hdr_deserialize(buf);

	CHECK(hdr.curr_inf == 2);
	CHECK(hdr.curr_hf == 7);
	CHECK(hdr.seg_len[0] == 3);
	CHECK(hdr.seg_len[1] == 3);
	CHECK(hdr.seg_len[2] == 4);
}

TEST_CASE("path: serialize_path")
{
	// Path from AS 221 to AS 121 in the test topology
	const PathMetaHdr hdr = test_meta_hdr();
	const auto info_fields = test_info_fields();
	const auto hop_fields = test_hop_fields();

	std::array<std::uint8_t, 100> buf;
	const int ret = path_serialize(hdr, info_fields, hop_fields, buf);

	CHECK(ret == 0);
	CHECK(std::memcmp(buf.data(), serialized_path, sizeof(serialized_path)) == 0);
}

TEST_CASE("path: serialize_path_buffer_too_small")
{
	const PathMetaHdr hdr = test_meta_hdr();
	const auto info_fields = test_info_fields();
	const auto hop_fields = test_hop_fields();

	std::array<std::uint8_t, sizeof(serialized_path) - 1> buf;
	CHECK(path_serialize(hdr, info_fields, hop_fields, buf) == SCION_ERR_BUF_TOO_SMALL);
}

TEST_CASE("path: deserialize_path")
{
	// Path from AS 221 to AS 121 in the test topology

	// clang-format off
	const std::uint8_t buf[] = {
		0x85, 0x00, 0x20, 0x82, 0x00, 0x00, 0x98, 0x90,
		0x67, 0x37, 0x5e, 0xfc, 0x00, 0x00, 0x8c, 0x1d,
		0x67, 0x37, 0x5e, 0xb3, 0x01, 0x00, 0xdc, 0x39,
		0x67, 0x37, 0x5e, 0xae, 0x00, 0x3f, 0x00, 0x02,
		0x00, 0x00, 0x87, 0x2d, 0x92, 0x63, 0xd1, 0x97,
		0x00, 0x3f, 0x00, 0x00, 0x01, 0xf4, 0xae, 0xe2,
		0x32, 0xfe, 0xe4, 0xdf, 0x00, 0x3f, 0x01, 0xf6,
		0x00, 0x00, 0x31, 0x76, 0xc2, 0x99, 0x18, 0xf2,
		0x00, 0x3f, 0x00, 0x00, 0x00, 0x03, 0xe1, 0x00,
		0x16, 0xdf, 0xd5, 0x4b, 0x00, 0x3f, 0x00, 0x00,
		0x00, 0x04, 0x25, 0x66, 0x37, 0x02, 0x8d, 0xda,
		0x00, 0x3f, 0x00, 0x03, 0x00, 0x00, 0x2c, 0xad,
		0xf3, 0x51, 0xb8, 0xbd,
	};
	// clang-format on

	PathFields fields;
	REQUIRE(path_deserialize(buf, fields) == 0);
	const PathFields *result = &fields;

	CHECK(result->hdr.curr_inf == 2);
	CHECK(result->hdr.curr_hf == 5);
	CHECK(result->hdr.seg_len[0] == 2);
	CHECK(result->hdr.seg_len[1] == 2);
	CHECK(result->hdr.seg_len[2] == 2);

	REQUIRE(result->num_inf == 3);
	REQUIRE(result->num_hf == 6);

	// Info Fields
	const InfoField expected_info[] = {
		InfoField{ false, false, 0x9890, 0x67375efc },
		InfoField{ false, false, 0x8c1d, 0x67375eb3 },
		InfoField{ false, true, 0xdc39, 0x67375eae },
	};
	for (std::size_t i = 0; i < 3; i++) {
		INFO("info field " << i);
		CHECK_FALSE(result->info_fields[i].peer);
		CHECK(result->info_fields[i] == expected_info[i]);
	}

	// Hop Fields
	const auto expected_hops = test_hop_fields();
	for (std::size_t i = 0; i < 6; i++) {
		INFO("hop field " << i);
		CHECK_FALSE(result->hop_fields[i].ingress_router_alert);
		CHECK_FALSE(result->hop_fields[i].egress_router_alert);
		CHECK(result->hop_fields[i] == expected_hops[i]);
	}
}

TEST_CASE("path: deserialize_path_not_enough_data")
{
	// The path of the serialization tests, one byte short
	PathFields fields;
	CHECK(path_deserialize(std::span(serialized_path, sizeof(serialized_path) - 1), fields)
		  == SCION_ERR_NOT_ENOUGH_DATA);

	CHECK(path_deserialize(std::span(serialized_path, kMetaLen - 1), fields) == SCION_ERR_NOT_ENOUGH_DATA);
}

namespace
{

scion_path_interface intf(scion_ia ia, scion_ifid id)
{
	scion_path_interface interface = {};
	interface.ia = ia;
	interface.id = id;
	return interface;
}

struct SegmentSpec {
	bool cons_dir;
	bool peer;
	std::uint8_t hops;
};

struct HopSpec {
	std::uint16_t ingress;
	std::uint16_t egress;
};

struct AlertSpec {
	std::size_t hop;
	bool ingress;
};

Path build_path(std::span<const SegmentSpec> segments, std::span<const HopSpec> hops)
{
	PathMetaHdr hdr;
	std::vector<InfoField> info_fields;
	std::vector<HopField> hop_fields;

	for (std::size_t i = 0; i < segments.size(); i++) {
		InfoField info;
		info.cons_dir = segments[i].cons_dir;
		info.peer = segments[i].peer;
		info_fields.push_back(info);
		hdr.seg_len[i] = segments[i].hops;
	}

	for (const HopSpec &spec : hops) {
		HopField hop;
		hop.exp_time = 63;
		hop.cons_ingress = spec.ingress;
		hop.cons_egress = spec.egress;
		hop_fields.push_back(hop);
	}

	auto raw_path = path_raw_init(hdr, info_fields, hop_fields);
	REQUIRE(raw_path.has_value());

	Path path;
	path.path_type = PathType::Scion;
	path.raw_path = std::move(*raw_path);
	return path;
}

void assert_router_alert(const Path &path, std::size_t hops_len, std::size_t alert_hop, bool alert_ingress)
{
	PathFields fields;
	REQUIRE(path_deserialize(path.raw_path, fields) == 0);
	const PathFields *result = &fields;
	REQUIRE(result->num_hf == hops_len);

	for (std::size_t i = 0; i < hops_len; i++) {
		INFO("hop " << i);
		CHECK(result->hop_fields[i].ingress_router_alert == (i == alert_hop && alert_ingress));
		CHECK(result->hop_fields[i].egress_router_alert == (i == alert_hop && !alert_ingress));
	}
}

void assert_router_alerts(
	std::span<const SegmentSpec> segments, std::span<const HopSpec> hops, std::span<const AlertSpec> expected)
{
	Path path = build_path(segments, hops);

	// All flags are set on the same path, a flag set earlier must be cleared.
	for (std::size_t i = 0; i < expected.size(); i++) {
		INFO("interface " << i);
		CHECK(scion_path_set_router_alert(&path, i) == 0);
		assert_router_alert(path, hops.size(), expected[i].hop, expected[i].ingress);
	}

	// An unknown interface leaves the path as it is.
	const PathRaw before = path.raw_path;
	CHECK(scion_path_set_router_alert(&path, expected.size()) == SCION_ERR_INDEX_OUT_OF_RANGE);
	CHECK(path.raw_path == before);
}

} // namespace

TEST_CASE("path: router_alert_up_segment")
{
	// Travel order is the stored order. The source AS is the last AS of the segment in construction direction.
	const SegmentSpec segments[] = { { false, false, 3 } };
	const HopSpec hops[] = { { 11, 0 }, { 21, 22 }, { 0, 31 } };
	const AlertSpec expected[] = { { 0, true }, { 1, false }, { 1, true }, { 2, false } };

	assert_router_alerts(segments, hops, expected);
}

TEST_CASE("path: router_alert_down_segment")
{
	const SegmentSpec segments[] = { { true, false, 3 } };
	const HopSpec hops[] = { { 0, 41 }, { 42, 43 }, { 44, 0 } };
	const AlertSpec expected[] = { { 0, false }, { 1, true }, { 1, false }, { 2, true } };

	assert_router_alerts(segments, hops, expected);
}

TEST_CASE("path: router_alert_up_core_down_segments")
{
	const SegmentSpec segments[] = { { false, false, 2 }, { false, false, 2 }, { true, false, 2 } };
	const HopSpec hops[] = { { 11, 0 }, { 0, 12 }, { 21, 0 }, { 0, 22 }, { 0, 31 }, { 32, 0 } };
	const AlertSpec expected[] = { { 0, true }, { 1, false }, { 2, true }, { 3, false }, { 4, false }, { 5, true } };

	assert_router_alerts(segments, hops, expected);
}

TEST_CASE("path: router_alert_shortcut")
{
	// The AS where the segments meet does not use the interfaces that lead to its parent, 12 and 14.
	const SegmentSpec segments[] = { { false, false, 2 }, { true, false, 2 } };
	const HopSpec hops[] = { { 11, 0 }, { 12, 13 }, { 14, 15 }, { 16, 0 } };
	const AlertSpec expected[] = { { 0, true }, { 1, false }, { 2, false }, { 3, true } };

	assert_router_alerts(segments, hops, expected);
}

TEST_CASE("path: router_alert_peering")
{
	// A peering link is used, so all interfaces of the hop fields where the segments meet are used.
	const SegmentSpec segments[] = { { false, true, 2 }, { true, true, 2 } };
	const HopSpec hops[] = { { 11, 0 }, { 51, 52 }, { 53, 54 }, { 55, 0 } };
	const AlertSpec expected[] = { { 0, true }, { 1, false }, { 1, true }, { 2, true }, { 2, false }, { 3, true } };

	assert_router_alerts(segments, hops, expected);
}

TEST_CASE("path: router_alert_empty_path")
{
	Path path;
	path.path_type = PathType::Empty;

	CHECK(scion_path_set_router_alert(&path, 0) == SCION_ERR_PATH_TYPE_INVALID);
}

// Tests of the C++ helpers and of the other C functions

TEST_CASE("path: path_is_same")
{
	auto make_path = [](std::vector<scion_path_interface> interfaces) {
		auto path = std::make_unique<Path>();
		path->path_type = PathType::Scion;
		path->metadata = std::make_unique<PathMetadata>();
		path->metadata->interfaces = std::move(interfaces);
		return path;
	};

	const auto a = make_path({ intf(1, 11), intf(2, 12) });
	const auto same = make_path({ intf(1, 11), intf(2, 12) });
	const auto other_id = make_path({ intf(1, 11), intf(2, 13) });
	const auto other_ia = make_path({ intf(1, 11), intf(3, 12) });
	const auto longer = make_path({ intf(1, 11), intf(2, 12), intf(2, 14), intf(4, 15) });

	CHECK(path_is_same(*a, *same));
	CHECK_FALSE(path_is_same(*a, *other_id));
	CHECK_FALSE(path_is_same(*a, *other_ia));
	CHECK_FALSE(path_is_same(*a, *longer));

	// Paths without metadata are the same if they have the same type
	Path empty_a;
	Path empty_b;
	CHECK(path_is_same(empty_a, empty_b));
	CHECK_FALSE(path_is_same(empty_a, *a));
	CHECK_FALSE(path_is_same(*a, empty_a));
	empty_b.path_type = PathType::Scion;
	CHECK_FALSE(path_is_same(empty_a, empty_b));
}

TEST_CASE("path: path_is_affected_by_scmp_error")
{
	Path path;
	path.path_type = PathType::Scion;
	path.metadata = std::make_unique<PathMetadata>();
	path.metadata->interfaces = { intf(0x1ff0000000110, 1), intf(0x1ff0000000111, 2), intf(0x1ff0000000111, 3),
		intf(0x1ff0000000112, 4) };

	scion_scmp_error error = {};
	error.type = SCION_SCMP_TYPE_EXTERNAL_INTERFACE_DOWN;
	error.info.external_interface_down.ia = 0x1ff0000000111;
	error.info.external_interface_down.interface = 2;
	CHECK(path_is_affected_by_scmp_error(path, error));

	error.info.external_interface_down.interface = 7;
	CHECK_FALSE(path_is_affected_by_scmp_error(path, error));

	error.type = SCION_SCMP_TYPE_INTERNAL_CONNECTIVITY_DOWN;
	error.info.internal_connectivity_down.ia = 0x1ff0000000111;
	error.info.internal_connectivity_down.ingress_interface = 3;
	error.info.internal_connectivity_down.egress_interface = 2;
	CHECK(path_is_affected_by_scmp_error(path, error));

	// The interfaces belong to different ASes
	error.info.internal_connectivity_down.ia = 0x1ff0000000110;
	CHECK_FALSE(path_is_affected_by_scmp_error(path, error));

	error.type = SCION_SCMP_TYPE_DESTINATION_UNREACHABLE;
	CHECK_FALSE(path_is_affected_by_scmp_error(path, error));

	// Paths without metadata are not affected
	Path no_meta;
	error.type = SCION_SCMP_TYPE_EXTERNAL_INTERFACE_DOWN;
	CHECK_FALSE(path_is_affected_by_scmp_error(no_meta, error));
}

TEST_CASE("path: path_is_down")
{
	Path path;
	CHECK_FALSE(scion_path_is_down(&path));
	path.down_since = 1234;
	CHECK(scion_path_is_down(&path));
}

TEST_CASE("path: path_free")
{
	scion_path_free(nullptr);

	auto *path = new Path;
	path->raw_path.resize(10);
	path->metadata = std::make_unique<PathMetadata>();
	scion_path_free(path);
}

TEST_CASE("path: reverse_scion_path")
{
	auto raw = path_raw_init(test_meta_hdr(), test_info_fields(), test_hop_fields());
	REQUIRE(raw.has_value());

	Path path;
	path.src = 1;
	path.dst = 2;
	path.path_type = PathType::Scion;
	path.raw_path = *raw;
	path.metadata = std::make_unique<PathMetadata>();

	CHECK(scion_path_reverse(&path) == 0);
	CHECK(path.src == 2);
	CHECK(path.dst == 1);
	CHECK(path.metadata == nullptr);
	CHECK(scion_path_get_metadata(&path) == nullptr);

	// Reversing twice gives the original path
	CHECK(scion_path_reverse(&path) == 0);
	CHECK(path.src == 1);
	CHECK(path.raw_path == *raw);
}

// A path that packets are received on keeps its buffer, also when an empty path is received in between.
TEST_CASE("path: set_raw_reuses_the_buffer")
{
	scion_path *path;
	REQUIRE(scion_path_create(&path) == 0);
	const std::uint8_t *buffer = path->raw_path.data();

	const std::uint8_t longer[] = { 1, 2, 3, 4, 5, 6, 7, 8 };
	CHECK(path_set_raw(*path, 1, 2, PathType::Scion, longer) == 0);
	CHECK(path->raw_path.data() == buffer);

	CHECK(path_set_raw(*path, 2, 1, PathType::Empty, {}) == 0);
	CHECK(path->path_type == PathType::Empty);
	CHECK(path->raw_path.empty());

	const std::uint8_t shorter[] = { 9, 10, 11, 12 };
	CHECK(path_set_raw(*path, 3, 4, PathType::Scion, shorter) == 0);
	CHECK(path->raw_path.data() == buffer);
	REQUIRE(path->raw_path.size() == sizeof(shorter));
	CHECK(std::memcmp(path->raw_path.data(), shorter, sizeof(shorter)) == 0);
	CHECK(path->src == 3);
	CHECK(path->dst == 4);
	CHECK(path->path_type == PathType::Scion);

	scion_path_free(path);
}

// Nothing of the previous path is kept, and the buffer grows for a path longer than any SCION path.
TEST_CASE("path: set_raw_replaces_the_content")
{
	scion_path *path;
	REQUIRE(scion_path_create(&path) == 0);
	path->metadata = std::make_unique<PathMetadata>();
	path->weight = 7;
	path->down_since = 8;

	std::vector<std::uint8_t> raw(1000, 0xab);
	CHECK(path_set_raw(*path, 1, 2, PathType::Scion, raw) == 0);

	CHECK(path->metadata == nullptr);
	CHECK(path->weight == 0);
	CHECK(path->down_since == 0);
	CHECK(path->raw_path == raw);

	scion_path_free(path);
}

TEST_CASE("path: path_get_metadata")
{
	Path path;
	path.path_type = PathType::Scion;
	CHECK(scion_path_get_metadata(&path) == nullptr);
}

TEST_CASE("path: path_byte_size")
{
	Path path;
	CHECK(path_byte_size(path, false) == sizeof(Path));

	path.raw_path.resize(100);
	CHECK(path_byte_size(path, false) == sizeof(Path) + 100);

	path.metadata = std::make_unique<PathMetadata>();
	path.metadata->ases.resize(3);
	path.metadata->interfaces.resize(4);
	path.metadata->notes = { "abc", "" };
	CHECK(path_byte_size(path, false)
		  == sizeof(Path) + 100 + sizeof(PathMetadata) + 3 * sizeof(scion_ia) + 4 * sizeof(scion_path_interface) + 3);
}
