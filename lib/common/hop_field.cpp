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

#include "common/hop_field.hpp"

#include <cstring>

#include "util/endian.hpp"

namespace scion
{

void hop_field_serialize(std::span<std::uint8_t, kHopLen> buf, const HopField &hop_field) noexcept
{
	std::uint8_t *out = buf.data();

	out[0] = 0;
	if (hop_field.egress_router_alert) {
		out[0] |= kHopFlagEgressRouterAlert;
	}
	if (hop_field.ingress_router_alert) {
		out[0] |= kHopFlagIngressRouterAlert;
	}
	out[1] = hop_field.exp_time;
	store_be16(out + 2, hop_field.cons_ingress);
	store_be16(out + 4, hop_field.cons_egress);
	(void)std::memcpy(out + 6, hop_field.mac.data(), kMacLen);
}

HopField hop_field_deserialize(std::span<const std::uint8_t, kHopLen> buf) noexcept
{
	const std::uint8_t *in = buf.data();

	HopField hop_field;
	hop_field.egress_router_alert = ((in[0] & kHopFlagEgressRouterAlert) != 0);
	hop_field.ingress_router_alert = ((in[0] & kHopFlagIngressRouterAlert) != 0);
	hop_field.exp_time = in[1];
	hop_field.cons_ingress = load_be16(in + 2);
	hop_field.cons_egress = load_be16(in + 4);
	(void)std::memcpy(hop_field.mac.data(), in + 6, kMacLen);
	return hop_field;
}

} // namespace scion
