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

#include "control_plane/pki/cert_chain.hpp"

namespace scion::pki {

Result<CertChain> cert_chain_parse(std::span<const std::uint8_t> as_cert, std::span<const std::uint8_t> ca_cert)
{
	Error err = cert_init();
	if (err != kOk) {
		return fail(err);
	}

	CertChain chain;
	int ret = chain.certs.parse_der(as_cert);
	if (ret == 0) {
		ret = chain.certs.parse_der(ca_cert);
	}
	if (ret != 0) {
		return fail(cert_error(ret, SCION_ERR_CERT_INVALID));
	}

	const mbedtls_x509_crt &as = *chain.certs.get();
	const mbedtls_x509_crt &ca = *as.next;
	bool found;
	if (cert_classify(as) != CertType::As || cert_classify(ca) != CertType::Ca
		|| !cert_covers(ca, cert_time(as.valid_from), cert_time(as.valid_to))
		|| !cert_find_ia(&as.subject, found, chain.ia) || !found) {
		return fail(SCION_ERR_CERT_INVALID);
	}

	return chain;
}

namespace {

struct VerifyContext {
	std::time_t now;
	// The CA certificate of the chain, which must be the certificate between the AS certificate and the root
	const mbedtls_x509_crt *ca;
	// The depth of the root certificate that the chain was verified against
	int root_depth;
};

// Checks the validity of the certificates of a chain at the time of the context instead of the time of the system.
// Called by mbedTLS for each certificate, from the root, which has the greatest depth, to the AS certificate.
int verify_certificate(void *ctx, mbedtls_x509_crt *crt, int depth, std::uint32_t *flags)
{
	auto *verify_ctx = static_cast<VerifyContext *>(ctx);

	*flags &= ~static_cast<std::uint32_t>(MBEDTLS_X509_BADCERT_EXPIRED | MBEDTLS_X509_BADCERT_FUTURE);
	if (verify_ctx->now < cert_time(crt->valid_from)) {
		*flags |= MBEDTLS_X509_BADCERT_FUTURE;
	}
	if (verify_ctx->now > cert_time(crt->valid_to)) {
		*flags |= MBEDTLS_X509_BADCERT_EXPIRED;
	}

	if (depth == 1 && crt != verify_ctx->ca) {
		*flags |= MBEDTLS_X509_BADCERT_NOT_TRUSTED;
	}
	if (depth > verify_ctx->root_depth) {
		verify_ctx->root_depth = depth;
	}

	return 0;
}

} // namespace

Error cert_chain_verify(const CertChain &chain, const Trc &trc, std::time_t now)
{
	if (ia_get_isd(chain.ia) != trc.isd || trc.roots.empty()) {
		return SCION_ERR_CERT_CHAIN_UNVERIFIED;
	}

	const Error err = cert_init();
	if (err != kOk) {
		return err;
	}

	// The chain is the AS certificate, issued by the CA certificate, issued by a root certificate of the TRC
	VerifyContext ctx{ now, chain.certs.get()->next, 0 };
	std::uint32_t flags = 0;
	const int ret = mbedtls_x509_crt_verify_with_profile(chain.certs.get(), trc.roots.get(), nullptr,
		&mbedtls_x509_crt_profile_default, nullptr, &flags, verify_certificate, &ctx);
	if (ret != 0 || flags != 0 || ctx.root_depth != 2) {
		return SCION_ERR_CERT_CHAIN_UNVERIFIED;
	}

	return kOk;
}

Error cert_chain_verify_signature(
	const CertChain &chain, int algorithm, std::span<const iovec> parts, std::span<const std::uint8_t> signature)
{
	psa_algorithm_t hash_alg;
	mbedtls_md_type_t md_type;
	switch (static_cast<SignatureAlgorithm>(algorithm)) {
	case SignatureAlgorithm::EcdsaWithSha256:
		hash_alg = PSA_ALG_SHA_256;
		md_type = MBEDTLS_MD_SHA256;
		break;
	case SignatureAlgorithm::EcdsaWithSha384:
		hash_alg = PSA_ALG_SHA_384;
		md_type = MBEDTLS_MD_SHA384;
		break;
	case SignatureAlgorithm::EcdsaWithSha512:
		hash_alg = PSA_ALG_SHA_512;
		md_type = MBEDTLS_MD_SHA512;
		break;
	default:
		return SCION_ERR_SIGNATURE_INVALID;
	}

	const Error err = cert_init();
	if (err != kOk) {
		return err;
	}

	return cert_verify_signature(*chain.certs.get(), hash_alg, md_type, parts, signature);
}

} // namespace scion::pki
