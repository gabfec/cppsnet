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

#pragma once

#include <cstdint>
#include <cstring>

#if defined(__APPLE__)
#include <libkern/OSByteOrder.h>
#define SCION_BE16(x) OSSwapHostToBigInt16(x)
#define SCION_BE32(x) OSSwapHostToBigInt32(x)
#define SCION_BE64(x) OSSwapHostToBigInt64(x)
#elif defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
#define SCION_BE16(x) (x)
#define SCION_BE32(x) (x)
#define SCION_BE64(x) (x)
#else
#define SCION_BE16(x) __builtin_bswap16(x)
#define SCION_BE32(x) __builtin_bswap32(x)
#define SCION_BE64(x) __builtin_bswap64(x)
#endif

namespace scion {

// Wire data is not necessarily aligned, so multi-byte fields must not be accessed by casting a buffer pointer. All
// functions use big endian (network byte order) on the wire. byte swapping is its own inverse, so the same macro
// converts in both directions.

[[nodiscard]] inline std::uint16_t load_be16(const std::uint8_t *buf) noexcept
{
	std::uint16_t value;
	std::memcpy(&value, buf, sizeof(value));
	return SCION_BE16(value);
}

[[nodiscard]] inline std::uint32_t load_be32(const std::uint8_t *buf) noexcept
{
	std::uint32_t value;
	std::memcpy(&value, buf, sizeof(value));
	return SCION_BE32(value);
}

[[nodiscard]] inline std::uint64_t load_be64(const std::uint8_t *buf) noexcept
{
	std::uint64_t value;
	std::memcpy(&value, buf, sizeof(value));
	return SCION_BE64(value);
}

inline void store_be16(std::uint8_t *buf, std::uint16_t value) noexcept
{
	const std::uint16_t be_value = SCION_BE16(value);
	std::memcpy(buf, &be_value, sizeof(be_value));
}

inline void store_be32(std::uint8_t *buf, std::uint32_t value) noexcept
{
	const std::uint32_t be_value = SCION_BE32(value);
	std::memcpy(buf, &be_value, sizeof(be_value));
}

inline void store_be64(std::uint8_t *buf, std::uint64_t value) noexcept
{
	const std::uint64_t be_value = SCION_BE64(value);
	std::memcpy(buf, &be_value, sizeof(be_value));
}

} // namespace scion
