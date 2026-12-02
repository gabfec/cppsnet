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
#include <span>
#include <vector>

#include "error.hpp"
#include "scion/scion_scmp.h"

namespace scion {

/** The length of the type, code and checksum that every SCMP message starts with. */
inline constexpr std::size_t kScmpHdrLen = 4;

// The functions of this header are the internal SCMP helpers (csnet: lib/data_plane/scmp.h). The public SCMP
// functions of include/scion/scion_scmp.h (scion_scmp_error_str/_print, scion_scmp_echo_len/_serialize/
// _deserialize, scion_scmp_traceroute_serialize/_deserialize) are implemented in data_plane/scmp.cpp with C linkage;
// the data of a deserialized echo message points into the buffer, nothing is allocated.

/**
 * The type of an SCMP message, 0 if the buffer is too short. A type that the SCMP specification does not define is
 * returned as it is (as a value cast to the enum).
 */
[[nodiscard]] scion_scmp_type scmp_get_type(std::span<const std::uint8_t> buf) noexcept;

/** The code of an SCMP message, 0 if the buffer is too short. */
[[nodiscard]] std::uint8_t scmp_get_code(std::span<const std::uint8_t> buf) noexcept;

/** Whether an SCMP message is an error message (type < 128). false for an empty buffer. */
[[nodiscard]] bool scmp_is_error(std::span<const std::uint8_t> buf) noexcept;

/** The name of an SCMP message type, "unknown" if the specification does not define it. Static string. */
[[nodiscard]] const char *scmp_type_str(scion_scmp_type type) noexcept;

/**
 * The description of an SCMP message code, "none" for code 0 of a type without codes, or "unknown" if the code is not
 * defined by the specification for the type. Static string.
 */
[[nodiscard]] const char *scmp_code_str(scion_scmp_type type, std::uint8_t code) noexcept;

/** The size of the serialized SCMP error message in bytes, 0 if the type is not a known SCMP error type. */
[[nodiscard]] std::size_t scmp_error_len(const scion_scmp_error &error) noexcept;

/**
 * Serializes an SCMP error message without the checksum (the checksum field is 0). Errors: SCION_ERR_BUF_TOO_SMALL if
 * buf is shorter than scmp_error_len(), SCION_ERR_PACKET_FIELD_INVALID if the type is not a known SCMP error type.
 */
[[nodiscard]] Error scmp_error_serialize(const scion_scmp_error &error, std::span<std::uint8_t> buf);

/**
 * Deserializes an SCMP error message. The quoted packet is not copied, error.packet points into the buffer, so the
 * error is valid as long as the buffer is. Errors: SCION_ERR_PACKET_FIELD_INVALID if the type is not a known SCMP error type,
 * SCION_ERR_BUF_TOO_SMALL (buffer shorter than the header of the type), SCION_ERR_MSG_TOO_LARGE (quoted packet
 * longer than 65535 bytes). The code and the checksum are not validated.
 */
[[nodiscard]] Error scmp_error_deserialize(std::span<const std::uint8_t> buf, scion_scmp_error &error);

/**
 * Writes the text of an SCMP error message, for example "SCMP error: destination unreachable (port unreachable)", to
 * a buffer (scion_scmp_error_str()). Errors: SCION_ERR_BUF_TOO_SMALL if the text does not fit, it is then cut.
 */
[[nodiscard]] Error scmp_error_str(const scion_scmp_error &error, char *buf, std::size_t buf_len);

} // namespace scion
