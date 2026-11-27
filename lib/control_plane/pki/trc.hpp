// Copyright 2024 ETH Zurich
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

// The TRCs (trust root configurations) of the control-plane PKI of SCION.
// https://docs.scion.org/en/latest/cryptography/trc.html

#pragma once

#include <cstddef>
#include <cstdint>
#include <ctime>
#include <span>
#include <vector>

#include "common/isd_as.hpp"
#include "control_plane/pki/cert.hpp"
#include "error.hpp"

namespace scion::pki {

/**
 * A TRC (trust root configuration) of an ISD (struct scion_trc of csnet). It holds the root certificates that the
 * certificate chains of the ASes of the ISD are verified against. Move only.
 */
struct Trc {
	Isd isd = 0;
	std::uint64_t base = 0;
	std::uint64_t serial = 0;
	std::time_t not_before = 0;
	std::time_t not_after = 0;
	/** The time in seconds after not_before during which the previous TRC is still valid, 0 for a base TRC. */
	std::uint32_t grace_period = 0;
	bool no_trust_reset = false;
	std::uint8_t quorum = 0;
	Certs roots;
	/** The encoding of the TRC, which a TRC update is verified with. */
	std::vector<std::uint8_t> der;
};

/**
 * Parses a TRC from its DER encoding, a CMS signed message. The signatures of the TRC are not verified, so the TRC must
 * come from a trusted source. Errors: SCION_ERR_TRC_INVALID if the TRC is malformed or breaks a rule of the PKI,
 * SCION_ERR_MEM_ALLOC_FAIL.
 */
[[nodiscard]] Result<Trc> trc_parse(std::span<const std::uint8_t> buf);

/**
 * Verifies that a TRC is an update of its predecessor: it follows the rules of a regular or a sensitive update, and the
 * voters of the predecessor voted for it with their signatures. Returns SCION_ERR_TRC_INVALID if it is not.
 */
[[nodiscard]] Error trc_verify_update(const Trc &trc, const Trc &predecessor);

} // namespace scion::pki
