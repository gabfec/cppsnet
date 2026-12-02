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

#include "data_plane/udp.hpp"

#include "util/endian.hpp"

namespace scion {

Result<std::size_t> udp_serialize(const Udp &udp, std::span<std::uint8_t> buf)
{
	if (kUdpHdrLen + static_cast<std::uint32_t>(udp.data_length) > UINT16_MAX) {
		return fail(SCION_ERR_MSG_TOO_LARGE);
	}

	if (buf.size() < kUdpHdrLen) {
		return fail(SCION_ERR_BUF_TOO_SMALL);
	}

	store_be16(buf.data(), udp.src_port);
	store_be16(buf.data() + 2, udp.dst_port);
	store_be16(buf.data() + 4, static_cast<std::uint16_t>(udp_len(udp)));

	// The socket sets the checksum, which covers the SCION header and the data
	store_be16(buf.data() + 6, 0);

	return kUdpHdrLen;
}

Result<Udp> udp_deserialize(std::span<const std::uint8_t> buf)
{
	if (buf.size() < kUdpHdrLen) {
		// incomplete header
		return fail(SCION_ERR_NOT_ENOUGH_DATA);
	}

	Udp udp;
	udp.src_port = load_be16(buf.data());
	udp.dst_port = load_be16(buf.data() + 2);
	const std::uint16_t udp_len = load_be16(buf.data() + 4);

	if (udp_len < kUdpHdrLen) {
		// declared length shorter than the header itself
		return fail(SCION_ERR_PACKET_FIELD_INVALID);
	}

	udp.data_length = static_cast<std::uint16_t>(udp_len - kUdpHdrLen);
	udp.data = udp.data_length > 0 ? buf.data() + kUdpHdrLen : nullptr;

	return udp;
}

} // namespace scion
