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

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

#include "error.hpp"
#include "scion/scion.h"

namespace scion {

inline constexpr std::size_t kIaBytes = 8;
inline constexpr std::uint16_t kIsdBits = 16;
inline constexpr std::uint16_t kAsBits = 48;
inline constexpr std::uint16_t kMaxIsd = 0xFFFF;
inline constexpr std::uint64_t kMaxAs = (std::uint64_t{1} << kAsBits) - 1;

using Isd = std::uint16_t;
using As = std::uint64_t;

/** Combines an ISD and an AS number to an ISD-AS (the AS is truncated to 48 bits). */
[[nodiscard]] constexpr scion_ia ia_from_isd_as(Isd isd, As as) noexcept
{
	return (static_cast<scion_ia>(isd) << kAsBits) | (static_cast<scion_ia>(as) & kMaxAs);
}

[[nodiscard]] constexpr Isd ia_get_isd(scion_ia ia) noexcept
{
	return static_cast<Isd>(ia >> kAsBits);
}

[[nodiscard]] constexpr As ia_get_as(scion_ia ia) noexcept
{
	return static_cast<As>(ia & kMaxAs);
}

/** The ISD-AS with the AS number 0, which matches every AS of the ISD. */
[[nodiscard]] constexpr scion_ia ia_to_wildcard(scion_ia ia) noexcept
{
	return ia_from_isd_as(ia_get_isd(ia), 0);
}

/** An ISD-AS is a wildcard if its ISD or its AS number is 0. */
[[nodiscard]] constexpr bool ia_is_wildcard(scion_ia ia) noexcept
{
	return ia_get_isd(ia) == 0 || ia_get_as(ia) == 0;
}

/**
 * Parses an ISD-AS like "1-ff00:0:110" or "1-64496" (BGP AS numbers below 2^32 are written in decimal).
 * Implements scion_ia_parse(). Errors: SCION_ERR_INVALID_ISD_AS_STR.
 */
[[nodiscard]] Result<scion_ia> ia_parse(std::string_view str);

/** Formats an ISD-AS, same text as scion_ia_str() (at most SCION_IA_STRLEN - 1 characters). */
[[nodiscard]] std::string ia_to_string(scion_ia ia);

} // namespace scion
