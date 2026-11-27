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

// The certificate chains of the ASes in the control-plane PKI of SCION, and the signatures of the control plane.
// https://docs.scion.org/en/latest/cryptography/certificates.html

#pragma once

#include <cstddef>
#include <cstdint>
#include <ctime>
#include <span>
#include <sys/uio.h>

#include "common/isd_as.hpp"
#include "control_plane/pki/cert.hpp"
#include "control_plane/pki/trc.hpp"
#include "error.hpp"

namespace scion::pki {

/** The certificate chain of an AS, which the AS signs its messages of the control plane with. Move only. */
struct CertChain {
	/** The AS certificate, followed by the CA certificate that issued it. */
	Certs certs;
	/** The ISD-AS of the AS certificate. */
	scion_ia ia = 0;

	/** The subject key ID of the AS certificate. */
	[[nodiscard]] std::span<const std::uint8_t> subject_key_id() const noexcept
	{
		const mbedtls_x509_buf &id = certs.get()->subject_key_id;
		return { id.p, id.len };
	}
};

/**
 * Parses a certificate chain from the DER encodings of its AS and CA certificates. Errors: SCION_ERR_CERT_INVALID if a
 * certificate is malformed or breaks a rule of the PKI, SCION_ERR_MEM_ALLOC_FAIL.
 */
[[nodiscard]] Result<CertChain> cert_chain_parse(std::span<const std::uint8_t> as_cert, std::span<const std::uint8_t> ca_cert);

/**
 * Verifies a certificate chain against a root certificate of a TRC of the ISD of the chain, at a time. Returns
 * SCION_ERR_CERT_CHAIN_UNVERIFIED if the chain cannot be verified.
 */
[[nodiscard]] Error cert_chain_verify(const CertChain &chain, const Trc &trc, std::time_t now);

/** The algorithms of the signatures of the control plane, with the values of proto.crypto.v1.SignatureAlgorithm. */
enum class SignatureAlgorithm : int {
	EcdsaWithSha256 = 1,
	EcdsaWithSha384 = 2,
	EcdsaWithSha512 = 3,
};

/**
 * Verifies a signature with the key of the AS certificate of a chain. The signed message is the concatenation of the
 * parts. Returns SCION_ERR_SIGNATURE_INVALID if the signature does not match or the algorithm is unknown.
 */
[[nodiscard]] Error cert_chain_verify_signature(const CertChain &chain, int algorithm, std::span<const iovec> parts,
	std::span<const std::uint8_t> signature);

} // namespace scion::pki
