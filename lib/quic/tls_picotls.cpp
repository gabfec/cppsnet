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

// TLS backend: picotls (TLS 1.3 handshake, QUIC API) with mbedTLS (cryptography through PSA, X.509).
//
// picotls has no certificate verification for its mbedTLS binding, so the server certificate is verified here with
// mbedtls_x509_crt_verify() (chain, validity, name) and the handshake signature with mbedtls_pk_verify_ext().

#include <array>
#include <cstddef>
#include <tuple>
#include <cstring>
#include <memory>
#include <new>
#include <string>

#include <picotls.h>
#include <picotls/mbedtls.h>

#include <ngtcp2/ngtcp2_crypto_picotls.h>

#include <mbedtls/pk.h>
#include <mbedtls/x509_crt.h>
#include <psa/crypto.h>

#include "quic/tls.hpp"

namespace scion::quic {

namespace {

// The verifier of the server certificate, which picotls knows by its first member
struct Verifier {
	ptls_verify_certificate_t super; // must be first
	mbedtls_x509_crt ca;

	Verifier()
	{
		std::memset(&super, 0, sizeof(super));
		mbedtls_x509_crt_init(&ca);
	}
	~Verifier()
	{
		mbedtls_x509_crt_free(&ca);
	}
	Verifier(const Verifier &) = delete;
	Verifier &operator=(const Verifier &) = delete;
};

static_assert(offsetof(Verifier, super) == 0, "picotls casts the verifier to its first member");

// A chain of certificates of the server, owned by picotls until it calls verify_sign()
struct Chain {
	mbedtls_x509_crt crt;

	Chain()
	{
		mbedtls_x509_crt_init(&crt);
	}
	~Chain()
	{
		mbedtls_x509_crt_free(&crt);
	}
	Chain(const Chain &) = delete;
	Chain &operator=(const Chain &) = delete;
};

ptls_key_exchange_algorithm_t *key_exchanges[] = { &ptls_mbedtls_x25519, &ptls_mbedtls_secp256r1, nullptr };

ptls_cipher_suite_t *cipher_suites[] = {
	&ptls_mbedtls_aes128gcmsha256,
#if defined(MBEDTLS_SHA384_C)
	&ptls_mbedtls_aes256gcmsha384,
#endif
	&ptls_mbedtls_chacha20poly1305sha256,
	nullptr,
};

// The signature schemes accepted from the server (sent in the signature_algorithms extension).
const std::uint16_t signature_algos[] = {
	PTLS_SIGNATURE_ECDSA_SECP256R1_SHA256,
	PTLS_SIGNATURE_ECDSA_SECP384R1_SHA384,
	PTLS_SIGNATURE_RSA_PSS_RSAE_SHA256,
	PTLS_SIGNATURE_RSA_PSS_RSAE_SHA384,
	PTLS_SIGNATURE_RSA_PSS_RSAE_SHA512,
	UINT16_MAX,
};

// Verifies the CertificateVerify signature with the public key of the server certificate. picotls calls it exactly
// once, with data.base == nullptr if the handshake failed before, and the context must be freed in either case.
int verify_sign(void *verify_ctx, std::uint16_t algo, ptls_iovec_t data, ptls_iovec_t sign)
{
	const std::unique_ptr<Chain> chain(static_cast<Chain *>(verify_ctx));
	mbedtls_pk_sigalg_t sigalg;
	mbedtls_md_type_t md;
	psa_algorithm_t hash_alg;

	if (data.base == nullptr) {
		return 0;
	}
	switch (algo) {
	case PTLS_SIGNATURE_ECDSA_SECP256R1_SHA256:
		sigalg = MBEDTLS_PK_SIGALG_ECDSA, md = MBEDTLS_MD_SHA256, hash_alg = PSA_ALG_SHA_256;
		break;
	case PTLS_SIGNATURE_ECDSA_SECP384R1_SHA384:
		sigalg = MBEDTLS_PK_SIGALG_ECDSA, md = MBEDTLS_MD_SHA384, hash_alg = PSA_ALG_SHA_384;
		break;
	case PTLS_SIGNATURE_RSA_PSS_RSAE_SHA256:
		sigalg = MBEDTLS_PK_SIGALG_RSA_PSS, md = MBEDTLS_MD_SHA256, hash_alg = PSA_ALG_SHA_256;
		break;
	case PTLS_SIGNATURE_RSA_PSS_RSAE_SHA384:
		sigalg = MBEDTLS_PK_SIGALG_RSA_PSS, md = MBEDTLS_MD_SHA384, hash_alg = PSA_ALG_SHA_384;
		break;
	case PTLS_SIGNATURE_RSA_PSS_RSAE_SHA512:
		sigalg = MBEDTLS_PK_SIGALG_RSA_PSS, md = MBEDTLS_MD_SHA512, hash_alg = PSA_ALG_SHA_512;
		break;
	default:
		return PTLS_ALERT_ILLEGAL_PARAMETER;
	}

	std::array<std::uint8_t, PSA_HASH_MAX_SIZE> hash;
	std::size_t hash_len;
	if (psa_hash_compute(hash_alg, data.base, data.len, hash.data(), hash.size(), &hash_len) != PSA_SUCCESS) {
		return PTLS_ERROR_LIBRARY;
	}
	if (mbedtls_pk_verify_ext(sigalg, &chain->crt.pk, md, hash.data(), hash_len, sign.base, sign.len) != 0) {
		return PTLS_ALERT_DECRYPT_ERROR;
	}
	return 0;
}

// Verifies the certificate chain of the server against the trusted CAs and the server name.
int verify_certificate(ptls_verify_certificate_t *self, ptls_t *tls, const char *server_name,
	int (**verify_sign_cb)(void *, std::uint16_t, ptls_iovec_t, ptls_iovec_t), void **verify_data, ptls_iovec_t *certs,
	std::size_t num_certs)
{
	auto *v = reinterpret_cast<Verifier *>(self);
	std::uint32_t flags = 0;
	(void)tls;

	if (num_certs == 0) {
		return PTLS_ALERT_CERTIFICATE_REQUIRED;
	}
	std::unique_ptr<Chain> chain(new (std::nothrow) Chain);
	if (chain == nullptr) {
		return PTLS_ERROR_NO_MEMORY;
	}
	for (std::size_t i = 0; i < num_certs; i++) {
		if (mbedtls_x509_crt_parse_der(&chain->crt, certs[i].base, certs[i].len) != 0) {
			return PTLS_ALERT_BAD_CERTIFICATE;
		}
	}
	if (mbedtls_x509_crt_verify(&chain->crt, &v->ca, nullptr, server_name, &flags, nullptr, nullptr) != 0) {
		return PTLS_ALERT_BAD_CERTIFICATE;
	}
	*verify_sign_cb = verify_sign;
	*verify_data = chain.release(); // the leaf certificate is the first one
	return 0;
}

std::unique_ptr<Verifier> verifier_new(const char *pem, std::size_t len)
{
	std::unique_ptr<Verifier> v(new (std::nothrow) Verifier);
	if (v == nullptr) {
		return nullptr;
	}
	// mbedtls_x509_crt_parse() wants PEM data with its terminating NUL
	const std::string buf(pem, len);
	const int ret = mbedtls_x509_crt_parse(
		&v->ca, reinterpret_cast<const unsigned char *>(buf.c_str()), std::strlen(buf.c_str()) + 1);
	if (ret != 0) { // also > 0: some certificates could not be parsed
		return nullptr;
	}
	v->super.cb = verify_certificate;
	v->super.algos = signature_algos;
	return v;
}

} // namespace

struct Tls {
	ptls_context_t ctx{};
	ngtcp2_crypto_picotls_ctx cptls{};
	ptls_raw_extension_t extensions[2]{};
	ptls_iovec_t alpn{};
	std::array<std::uint8_t, 255> alpn_buf{};
	std::unique_ptr<Verifier> verifier;

	Tls() = default;
	~Tls()
	{
		ngtcp2_crypto_picotls_deconfigure_session(&cptls);
		if (cptls.ptls != nullptr) {
			ptls_free(cptls.ptls);
		}
	}
	Tls(const Tls &) = delete;
	Tls &operator=(const Tls &) = delete;
};

void TlsDeleter::operator()(Tls *tls) const noexcept
{
	delete tls;
}

Result<TlsPtr> tls_new(const scion_quic_config &config, ngtcp2_crypto_conn_ref *conn_ref)
{
	const std::size_t alpn_len = std::strlen(config.alpn);
	if (alpn_len == 0 || alpn_len > std::tuple_size_v<decltype(Tls::alpn_buf)> || psa_crypto_init() != PSA_SUCCESS) {
		return fail(SCION_ERR_TLS_SETUP_FAIL);
	}
	TlsPtr t(new (std::nothrow) Tls);
	if (t == nullptr) {
		return fail(SCION_ERR_MEM_ALLOC_FAIL);
	}
	t->ctx.random_bytes = ptls_mbedtls_random_bytes;
	t->ctx.get_time = &ptls_get_time;
	t->ctx.key_exchanges = key_exchanges;
	t->ctx.cipher_suites = cipher_suites;
	t->ctx.require_dhe_on_psk = 1;
	if (config.ca_pem != nullptr) {
		t->verifier = verifier_new(config.ca_pem, config.ca_pem_len);
		if (t->verifier == nullptr) {
			return fail(SCION_ERR_TLS_SETUP_FAIL);
		}
		t->ctx.verify_certificate = &t->verifier->super;
	} // else: picotls accepts any server certificate
	if (ngtcp2_crypto_picotls_configure_client_context(&t->ctx) != 0) {
		return fail(SCION_ERR_TLS_SETUP_FAIL);
	}

	ngtcp2_crypto_picotls_ctx_init(&t->cptls);
	t->cptls.ptls = ptls_client_new(&t->ctx);
	if (t->cptls.ptls == nullptr) {
		return fail(SCION_ERR_TLS_SETUP_FAIL);
	}
	*ptls_get_data_ptr(t->cptls.ptls) = conn_ref;

	ptls_handshake_properties_t *props = &t->cptls.handshake_properties;
	// Room for the QUIC transport parameters, filled in by ngtcp2_crypto_picotls_configure_client_session().
	t->extensions[0].type = UINT16_MAX;
	t->extensions[1].type = UINT16_MAX;
	props->additional_extensions = t->extensions;
	std::memcpy(t->alpn_buf.data(), config.alpn, alpn_len);
	t->alpn = ptls_iovec_init(t->alpn_buf.data(), alpn_len);
	props->client.negotiated_protocols.list = &t->alpn;
	props->client.negotiated_protocols.count = 1;
	if (config.server_name != nullptr && ptls_set_server_name(t->cptls.ptls, config.server_name, 0) != 0) {
		return fail(SCION_ERR_TLS_SETUP_FAIL);
	}
	return t;
}

Error tls_attach(Tls &tls, ngtcp2_conn *conn)
{
	if (ngtcp2_crypto_picotls_configure_client_session(&tls.cptls, conn) != 0) {
		return SCION_ERR_TLS_SETUP_FAIL;
	}
	ngtcp2_conn_set_tls_native_handle(conn, &tls.cptls);
	return kOk;
}

bool tls_random(std::uint8_t *buf, std::size_t len) noexcept
{
	return psa_generate_random(buf, len) == PSA_SUCCESS;
}

} // namespace scion::quic
