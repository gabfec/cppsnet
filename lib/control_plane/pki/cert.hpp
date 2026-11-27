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

// The certificates of the control-plane PKI of SCION and their rules, which TRCs and certificate chains share.
// https://docs.scion.org/en/latest/cryptography/certificates.html

#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <mbedtls/oid.h>
#include <mbedtls/pk.h>
#include <mbedtls/x509_crt.h>
#include <psa/crypto.h>
#include <span>
#include <sys/uio.h>
#include <utility>

#include "common/isd_as.hpp"
#include "error.hpp"

namespace scion::pki {

/**
 * Owns a list of X.509 certificates of mbedTLS (an mbedtls_x509_crt and the certificates chained to it). Move only:
 * the first certificate is a value, the others are allocated by mbedTLS and only pointed to, so moving the value
 * moves the whole list.
 */
class Certs {
public:
	Certs() noexcept
	{
		mbedtls_x509_crt_init(&crt_);
	}
	~Certs()
	{
		mbedtls_x509_crt_free(&crt_);
	}
	Certs(Certs &&other) noexcept : crt_(other.crt_)
	{
		mbedtls_x509_crt_init(&other.crt_);
	}
	Certs &operator=(Certs &&other) noexcept
	{
		if (this != &other) {
			mbedtls_x509_crt_free(&crt_);
			crt_ = other.crt_;
			mbedtls_x509_crt_init(&other.crt_);
		}
		return *this;
	}
	Certs(const Certs &) = delete;
	Certs &operator=(const Certs &) = delete;

	/** The first certificate. mbedTLS takes the certificates as mutable, also where it only reads them. */
	[[nodiscard]] mbedtls_x509_crt *get() const noexcept
	{
		return const_cast<mbedtls_x509_crt *>(&crt_);
	}
	/** Whether the list has no certificate. */
	[[nodiscard]] bool empty() const noexcept
	{
		return crt_.raw.p == nullptr;
	}
	/** Appends a certificate from its DER encoding, an mbedTLS error on failure. */
	int parse_der(std::span<const std::uint8_t> der) noexcept
	{
		return mbedtls_x509_crt_parse_der(&crt_, der.data(), der.size());
	}

private:
	mbedtls_x509_crt crt_;
};

/** The types of the certificates of the PKI. */
enum class CertType { Invalid, Sensitive, Regular, Root, Ca, As };

/** Initializes the cryptography of mbedTLS, which a certificate needs before it is parsed or verified. */
[[nodiscard]] Error cert_init() noexcept;

/** The time of an X.509 time, in seconds since 1970-01-01 UTC. */
[[nodiscard]] std::time_t cert_time(const mbedtls_x509_time &t) noexcept;

/** Whether the validity period of a certificate covers a period. */
[[nodiscard]] bool cert_covers(const mbedtls_x509_crt &crt, std::time_t not_before, std::time_t not_after) noexcept;

/**
 * Finds the ISD-AS in a distinguished name. It must be in its canonical form and must not be a wildcard. Returns false
 * if the name is invalid, otherwise true, with found set and ia the ISD-AS if it was found.
 */
[[nodiscard]] bool cert_find_ia(const mbedtls_x509_name *name, bool &found, scion_ia &ia) noexcept;

/**
 * Classifies a certificate by its extended key usages and its key usages, and checks it against the rules of its type.
 * Returns CertType::Invalid if it breaks a rule.
 */
[[nodiscard]] CertType cert_classify(const mbedtls_x509_crt &crt) noexcept;

/**
 * The error of a failed parse of a certificate by mbedTLS: SCION_ERR_MEM_ALLOC_FAIL if it ran out of memory, otherwise
 * the error for an invalid certificate.
 */
[[nodiscard]] Error cert_error(int ret, Error invalid) noexcept;

/**
 * Verifies an ECDSA signature over the concatenation of the parts with the key of a certificate. Returns
 * SCION_ERR_SIGNATURE_INVALID if the key is not an ECDSA key or the signature does not match.
 */
[[nodiscard]] Error cert_verify_signature(const mbedtls_x509_crt &crt, psa_algorithm_t hash_alg,
	mbedtls_md_type_t md_type, std::span<const iovec> parts, std::span<const std::uint8_t> signature) noexcept;

/** Whether an OID of mbedTLS is the one given as a string literal (MBEDTLS_OID_CMP of csnet). */
template <std::size_t N>
[[nodiscard]] bool oid_equal(const char (&oid)[N], const mbedtls_x509_buf &buf) noexcept
{
	return buf.len == N - 1 && std::memcmp(buf.p, oid, N - 1) == 0;
}

} // namespace scion::pki
