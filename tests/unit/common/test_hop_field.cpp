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

#include "common/hop_field.hpp"
#include "testing.hpp"

using namespace scion;

TEST_CASE("hop_field: serialize_hop_field")
{
	HopField hop_field;
	hop_field.ingress_router_alert = false;
	hop_field.egress_router_alert = false;
	hop_field.exp_time = 63;
	hop_field.cons_ingress = 301;
	hop_field.cons_egress = 0;
	hop_field.mac = { 0x60, 0xe4, 0xba, 0xd9, 0xf1, 0xbe };

	std::array<std::uint8_t, kHopLen> buf;
	hop_field_serialize(buf, hop_field);

	const std::array<std::uint8_t, kHopLen> test_buf = {
		0x00,
		0x3f,
		0x01,
		0x2d,
		0x00,
		0x00,
		0x60,
		0xe4,
		0xba,
		0xd9,
		0xf1,
		0xbe,
	};

	CHECK(buf == test_buf);
}

TEST_CASE("hop_field: deserialize_hop_field")
{
	const std::array<std::uint8_t, kHopLen> buf = {
		0x00,
		0x3f,
		0x01,
		0x2d,
		0x00,
		0x00,
		0x60,
		0xe4,
		0xba,
		0xd9,
		0xf1,
		0xbe,
	};

	const std::array<std::uint8_t, kMacLen> mac = { 0x60, 0xe4, 0xba, 0xd9, 0xf1, 0xbe };

	const HopField hop_field = hop_field_deserialize(buf);

	CHECK_FALSE(hop_field.ingress_router_alert);
	CHECK_FALSE(hop_field.egress_router_alert);
	CHECK(hop_field.exp_time == 63);
	CHECK(hop_field.cons_ingress == 301);
	CHECK(hop_field.cons_egress == 0);
	CHECK(hop_field.mac == mac);
}

TEST_CASE("hop_field: hop_field_router_alerts")
{
	const struct {
		bool ingress;
		bool egress;
		std::uint8_t flags;
	} cases[] = { { false, false, 0x00 }, { false, true, 0x01 }, { true, false, 0x02 }, { true, true, 0x03 } };

	for (const auto &c : cases) {
		HopField hop_field;
		hop_field.ingress_router_alert = c.ingress;
		hop_field.egress_router_alert = c.egress;

		std::array<std::uint8_t, kHopLen> buf;
		hop_field_serialize(buf, hop_field);
		CHECK(buf[0] == c.flags);

		const HopField parsed = hop_field_deserialize(buf);
		CHECK(parsed.ingress_router_alert == c.ingress);
		CHECK(parsed.egress_router_alert == c.egress);
	}
}

TEST_CASE("hop_field: hop_field_round_trip_extremes")
{
	HopField hop_field;
	hop_field.exp_time = UINT8_MAX;
	hop_field.cons_ingress = UINT16_MAX;
	hop_field.cons_egress = UINT16_MAX;
	hop_field.mac.fill(0xff);

	std::array<std::uint8_t, kHopLen> buf;
	hop_field_serialize(buf, hop_field);

	const HopField parsed = hop_field_deserialize(buf);
	CHECK(parsed.exp_time == UINT8_MAX);
	CHECK(parsed.cons_ingress == UINT16_MAX);
	CHECK(parsed.cons_egress == UINT16_MAX);
	CHECK(parsed.mac == hop_field.mac);
	CHECK(parsed == hop_field);
}
