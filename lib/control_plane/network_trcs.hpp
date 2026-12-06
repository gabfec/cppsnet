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

// The TRCs of a network, and the certificate chains that are verified against them.

#pragma once

#include <cstddef>
#include <cstdint>
#include <ctime>
#include <mutex>
#include <span>
#include <vector>

#include "common/isd_as.hpp"
#include "control_plane/pki/cert_chain.hpp"
#include "control_plane/pki/trc.hpp"
#include "error.hpp"

struct scion_network;

namespace scion {

/**
 * The TRCs of a network (struct scion_trc_store of csnet). A network is shared between threads, so the TRCs are only
 * accessed with the lock held. A network only has a store once it has a TRC.
 */
struct TrcStore {
	std::mutex lock;
	std::vector<pki::Trc> trcs;
};

/** Whether a network has a TRC to verify the control plane with. */
[[nodiscard]] bool network_has_trcs(const struct ::scion_network &net);

/**
 * Verifies a certificate chain against the TRCs of its ISD that are active at a time: the latest TRC, and in its grace
 * period the TRC before it. Returns SCION_ERR_CERT_CHAIN_UNVERIFIED if the chain cannot be verified, also if the
 * network has no active TRC of the ISD.
 */
[[nodiscard]] Error network_verify_chain(const struct ::scion_network &net, const pki::CertChain &chain, std::time_t now);

/**
 * Verifies a certificate chain that the control plane returned for a request: it must be the chain of an AS with a
 * subject key ID, and the network must verify it at a time, see network_verify_chain(). Returns
 * SCION_ERR_CERT_CHAIN_UNVERIFIED if it is not the requested chain or cannot be verified.
 */
[[nodiscard]] Error network_verify_requested_chain(const struct ::scion_network &net, const pki::CertChain &chain,
	scion_ia ia, std::span<const std::uint8_t> subject_key_id, std::time_t now);

/**
 * Updates the TRCs of an ISD up to a TRC, as far as the network does not have it: fetches the TRCs after the latest TRC
 * of the ISD from the control plane, and adds each that is valid at a time and an update of the TRC before it.
 * Returns SCION_ERR_TRC_INVALID if a TRC is not such an update, also if the network has no TRC of the ISD with the
 * same base number.
 */
[[nodiscard]] Error network_update_trcs(
	const struct ::scion_network &net, Isd isd, std::uint64_t base, std::uint64_t serial, std::time_t now);

/**
 * Loads the TRCs of the files with the extension .trc of a directory into a network (scion_network_load_trcs()).
 * Errors: SCION_ERR_FILE_NOT_FOUND if the directory or a file cannot be read, SCION_ERR_TRC_INVALID if a file is not a
 * valid TRC.
 */
[[nodiscard]] Error network_load_trcs(struct ::scion_network &net, const char *dir);

} // namespace scion
