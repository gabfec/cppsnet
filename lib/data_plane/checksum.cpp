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

#include "data_plane/checksum.hpp"

#include <algorithm>
#include <array>
#include <cstring>

#include "common/isd_as.hpp"
#include "util/endian.hpp"

namespace scion {

namespace {

std::uint16_t fold(std::uint64_t sum) noexcept
{
	while (sum > 0xffff) {
		sum = (sum >> 16) + (sum & 0xffff);
	}
	return static_cast<std::uint16_t>(sum);
}

std::uint16_t swap_bytes(std::uint16_t value) noexcept
{
	return static_cast<std::uint16_t>(value << 8 | value >> 8);
}

} // namespace

Checksum checksum_init(const Packet &packet, std::uint32_t upper_layer_len, std::uint8_t protocol) noexcept
{
	Checksum checksum;

	std::array<std::uint8_t, 2 * kIaBytes> ias;
	store_be64(ias.data(), packet.dst_ia);
	store_be64(ias.data() + kIaBytes, packet.src_ia);
	checksum_add(checksum, ias);

	// Host addresses are 4, 8, 12 or 16 bytes long, so the words stay aligned
	checksum_add(checksum, { packet.raw_dst_addr.data(), packet.raw_dst_addr_length });
	checksum_add(checksum, { packet.raw_src_addr.data(), packet.raw_src_addr_length });

	checksum.sum += (upper_layer_len >> 16) + (upper_layer_len & 0xffff) + protocol;
	return checksum;
}

void checksum_add(Checksum &checksum, std::span<const std::uint8_t> buf) noexcept
{
	const std::uint8_t *data = buf.data();
	const std::size_t len = buf.size();

	// The sum does not depend on the byte order (RFC 1071, section 2), so the words are added in the byte order of
	// the host, 8 bytes at a time, and the folded sum is converted once. Four independent sums of 8 bytes, which keep
	// their carries, let the processor add in parallel. A carry out of 64 bits is worth 1, as 2^64 = 1 modulo 2^16 - 1.
	std::array<std::uint64_t, 4> sums{};
	std::array<std::uint64_t, 4> carries{};
	std::size_t i = 0;
	for (; i + 32 <= len; i += 32) {
		for (std::size_t k = 0; k < 4; k++) {
			std::uint64_t words;
			(void)std::memcpy(&words, data + i + 8 * k, sizeof(words));
			sums[k] += words;
			carries[k] += sums[k] < words;
		}
	}

	std::uint64_t sum = 0;
	for (std::size_t k = 0; k < 4; k++) {
		sum += (sums[k] & 0xffffffff) + (sums[k] >> 32) + carries[k];
	}
	for (; i + 8 <= len; i += 8) {
		std::uint64_t words;
		(void)std::memcpy(&words, data + i, sizeof(words));
		sum += (words & 0xffffffff) + (words >> 32);
	}
	for (; i + 2 <= len; i += 2) {
		std::uint16_t word;
		(void)std::memcpy(&word, data + i, sizeof(word));
		sum += word;
	}
	if (i < len) {
		// The last byte is the first byte of a word that is padded with 0
		std::uint16_t word = 0;
		(void)std::memcpy(&word, data + i, 1);
		sum += word;
	}

	const std::uint16_t part = SCION_BE16(fold(sum));
	// After an odd number of bytes, the bytes of this part are the second bytes of the words where they were the
	// first, which swaps the bytes of its sum
	checksum.sum += checksum.odd ? swap_bytes(part) : part;
	checksum.odd = checksum.odd != (len % 2 == 1);
}

void checksum_add_iov(Checksum &checksum, std::span<const iovec> iov, std::size_t len) noexcept
{
	for (std::size_t i = 0; i < iov.size() && len > 0; i++) {
		const std::size_t part_len = std::min(iov[i].iov_len, len);
		checksum_add(checksum, { static_cast<const std::uint8_t *>(iov[i].iov_base), part_len });
		len -= part_len;
	}
}

std::uint16_t checksum_finish(const Checksum &checksum) noexcept
{
	return static_cast<std::uint16_t>(~fold(checksum.sum));
}

} // namespace scion
