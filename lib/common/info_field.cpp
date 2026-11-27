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

#include "common/info_field.hpp"

#include "util/endian.hpp"

namespace scion
{

void info_field_serialize(std::span<std::uint8_t, kInfoLen> buf, const InfoField &info_field) noexcept
{
	std::uint8_t *out = buf.data();

	out[0] = 0;
	if (info_field.cons_dir) {
		out[0] |= kInfoFlagConsDir;
	}
	if (info_field.peer) {
		out[0] |= kInfoFlagPeer;
	}
	out[1] = 0; // reserved
	store_be16(out + 2, info_field.seg_id);
	store_be32(out + 4, info_field.timestamp);
}

InfoField info_field_deserialize(std::span<const std::uint8_t, kInfoLen> buf) noexcept
{
	const std::uint8_t *in = buf.data();

	InfoField info_field;
	info_field.cons_dir = ((in[0] & kInfoFlagConsDir) != 0);
	info_field.peer = ((in[0] & kInfoFlagPeer) != 0);
	info_field.seg_id = load_be16(in + 2);
	info_field.timestamp = load_be32(in + 4);
	return info_field;
}

} // namespace scion
