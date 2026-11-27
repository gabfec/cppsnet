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

// TLS of the test server with picotls and mbedTLS: the certificate is loaded with ptls_load_certificates(), the
// handshake is signed (ECDSA P-256) with mbedtls_pk_sign().

#include <array>
#include <cstddef>
#include <cstdlib>
#include <cstring>
#include <new>
#include <string>

#include <picotls.h>
#include <picotls/mbedtls.h>
#include <picotls/pembase64.h>

#include <ngtcp2/ngtcp2_crypto_picotls.h>

#include <mbedtls/pk.h>
#include <psa/crypto.h>

#include "quic_test_server.hpp"

namespace {

struct Signer {
	ptls_sign_certificate_t super; // must be first
	mbedtls_pk_context key;
};

struct Session {
	ngtcp2_crypto_picotls_ctx cptls;
	ptls_raw_extension_t extensions[2];
};

ptls_key_exchange_algorithm_t *key_exchanges[] = { &ptls_mbedtls_x25519, &ptls_mbedtls_secp256r1, nullptr };
ptls_cipher_suite_t *cipher_suites[] = { &ptls_mbedtls_aes128gcmsha256, &ptls_mbedtls_chacha20poly1305sha256,
	nullptr };

int sign(ptls_sign_certificate_t *self, ptls_t *tls, ptls_async_job_t **async, std::uint16_t *selected_algorithm,
	ptls_buffer_t *output, ptls_iovec_t input, const std::uint16_t *algorithms, std::size_t num_algorithms)
{
	auto *signer = reinterpret_cast<Signer *>(self);
	std::array<std::uint8_t, 32> hash;
	std::array<std::uint8_t, MBEDTLS_PK_SIGNATURE_MAX_SIZE> sig;
	std::size_t hash_len;
	std::size_t sig_len;
	(void)tls;
	(void)async;

	for (std::size_t i = 0;; i++) {
		if (i == num_algorithms) {
			return PTLS_ALERT_HANDSHAKE_FAILURE;
		}
		if (algorithms[i] == PTLS_SIGNATURE_ECDSA_SECP256R1_SHA256) {
			break;
		}
	}
	if (psa_hash_compute(PSA_ALG_SHA_256, input.base, input.len, hash.data(), hash.size(), &hash_len) != PSA_SUCCESS
		|| mbedtls_pk_sign(&signer->key, MBEDTLS_MD_SHA256, hash.data(), hash_len, sig.data(), sig.size(), &sig_len)
			   != 0) {
		return PTLS_ERROR_LIBRARY;
	}
	*selected_algorithm = PTLS_SIGNATURE_ECDSA_SECP256R1_SHA256;
	return ptls_buffer__do_pushv(output, sig.data(), sig_len);
}

int on_client_hello(ptls_on_client_hello_t *self, ptls_t *tls, ptls_on_client_hello_parameters_t *params)
{
	(void)self;
	for (std::size_t i = 0; i < params->negotiated_protocols.count; i++) {
		const ptls_iovec_t proto = params->negotiated_protocols.list[i];
		if (proto.len == std::strlen(kQuicTestAlpn) && std::memcmp(proto.base, kQuicTestAlpn, proto.len) == 0) {
			return ptls_set_negotiated_protocol(tls, reinterpret_cast<const char *>(proto.base), proto.len);
		}
	}
	return PTLS_ALERT_NO_APPLICATION_PROTOCOL;
}

} // namespace

struct QuicTestTls {
	ptls_context_t ctx;
	ptls_on_client_hello_t on_client_hello;
	Signer signer;
};

QuicTestTls *quic_test_tls_new()
{
	auto *tls = static_cast<QuicTestTls *>(std::calloc(1, sizeof(QuicTestTls)));
	const std::string key = quic_test_read_file("server.key");

	if (tls == nullptr || key.empty() || psa_crypto_init() != PSA_SUCCESS) {
		quic_test_tls_free(tls);
		return nullptr;
	}
	mbedtls_pk_init(&tls->signer.key);
	if (mbedtls_pk_parse_key(&tls->signer.key, reinterpret_cast<const unsigned char *>(key.c_str()), key.size() + 1,
			nullptr, 0)
		!= 0) {
		quic_test_tls_free(tls);
		return nullptr;
	}
	tls->signer.super.cb = sign;
	tls->on_client_hello.cb = on_client_hello;
	tls->ctx.random_bytes = ptls_mbedtls_random_bytes;
	tls->ctx.get_time = &ptls_get_time;
	tls->ctx.key_exchanges = key_exchanges;
	tls->ctx.cipher_suites = cipher_suites;
	tls->ctx.sign_certificate = &tls->signer.super;
	tls->ctx.on_client_hello = &tls->on_client_hello;
	tls->ctx.require_dhe_on_psk = 1;
	if (ptls_load_certificates(&tls->ctx, QUIC_TEST_DATA_DIR "/server.pem") != 0
		|| ngtcp2_crypto_picotls_configure_server_context(&tls->ctx) != 0) {
		quic_test_tls_free(tls);
		return nullptr;
	}
	return tls;
}

void quic_test_tls_free(QuicTestTls *tls)
{
	if (tls == nullptr) {
		return;
	}
	for (std::size_t i = 0; i < tls->ctx.certificates.count; i++) {
		std::free(tls->ctx.certificates.list[i].base);
	}
	std::free(tls->ctx.certificates.list);
	mbedtls_pk_free(&tls->signer.key);
	std::free(tls);
}

void *quic_test_tls_session_new(QuicTestTls *tls, ngtcp2_crypto_conn_ref *conn_ref, void **native_handle)
{
	auto *s = static_cast<Session *>(std::calloc(1, sizeof(Session)));
	if (s == nullptr) {
		return nullptr;
	}
	ngtcp2_crypto_picotls_ctx_init(&s->cptls);
	s->cptls.ptls = ptls_server_new(&tls->ctx);
	if (s->cptls.ptls == nullptr) {
		std::free(s);
		return nullptr;
	}
	*ptls_get_data_ptr(s->cptls.ptls) = conn_ref;
	s->extensions[0].type = UINT16_MAX;
	s->extensions[1].type = UINT16_MAX;
	s->cptls.handshake_properties.additional_extensions = s->extensions;
	if (ngtcp2_crypto_picotls_configure_server_session(&s->cptls) != 0) {
		quic_test_tls_session_free(s);
		return nullptr;
	}
	*native_handle = &s->cptls;
	return s;
}

void quic_test_tls_session_free(void *session)
{
	auto *s = static_cast<Session *>(session);
	if (s == nullptr) {
		return;
	}
	ngtcp2_crypto_picotls_deconfigure_session(&s->cptls);
	ptls_free(s->cptls.ptls);
	std::free(s);
}

void quic_test_tls_random(std::uint8_t *buf, std::size_t len)
{
	ptls_mbedtls_random_bytes(buf, len);
}
