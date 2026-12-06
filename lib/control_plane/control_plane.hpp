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
#include <ctime>
#include <span>

#include "common/isd_as.hpp"
#include "control_plane/network.hpp"
#include "control_plane/pki/cert_chain.hpp"
#include "control_plane/pki/trc.hpp"
#include "control_plane/segment.hpp"
#include "error.hpp"

// The requests that a network makes to the control plane of its local AS (control_plane/control_plane.h of csnet).
// Each API of the control plane implements them in its own directory, of which the build selects one.

namespace scion {

/** The up, core and down path segments that the paths from a source AS to a destination AS are built from. */
struct FetchedSegments {
	PathSegmentList ups;
	PathSegmentList cores;
	PathSegmentList downs;
};

/**
 * Fetches the up, core and down path segments that the paths from a source AS to another destination AS are built
 * from. A list is empty if the paths need no segments of its type.
 */
[[nodiscard]] Result<FetchedSegments> fetch_segments(const Network &net, scion_ia src, scion_ia dst);

/**
 * Fetches the certificate chains of an AS with a subject key ID, and returns the first one that the network verifies
 * at a time, see network_verify_requested_chain(). SCION_ERR_CERT_CHAIN_UNVERIFIED if none of them can be verified.
 */
[[nodiscard]] Result<pki::CertChain> fetch_chain(
	const Network &net, scion_ia ia, std::span<const std::uint8_t> subject_key_id, std::time_t now);

/**
 * Fetches a TRC of an ISD with a base and a serial number. SCION_ERR_TRC_INVALID if the control plane does not have
 * it.
 */
[[nodiscard]] Result<pki::Trc> fetch_trc(const Network &net, Isd isd, std::uint64_t base, std::uint64_t serial);

} // namespace scion
