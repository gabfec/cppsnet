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

#include <expected>
#include <utility>

#include "scion/scion.h"

namespace scion {

/**
 * The error type of the whole library: 0 is success, a negative value is one of the SCION_ERR_* values of
 * include/scion/scion.h. It is a plain int so that it converts to and from the codes of the C API without any mapping.
 */
using Error = int;

/** The success value of an Error. */
inline constexpr Error kOk = 0;

/**
 * The result of a function that produces a value: either the value or an Error (always negative).
 *
 * Callers must check has_value() / operator bool before dereferencing. Do not call value(): without exceptions it
 * aborts.
 */
template <class T>
using Result = std::expected<T, Error>;

/** Creates the failure of a Result: return scion::fail(SCION_ERR_GENERIC); */
[[nodiscard]] inline std::unexpected<Error> fail(Error err)
{
	return std::unexpected<Error>(err);
}

/**
 * Returns a description of an error code, same texts as scion_strerror() of the C API. Never returns nullptr, unknown
 * codes yield "unknown error".
 */
const char *strerror(Error err) noexcept;

} // namespace scion
