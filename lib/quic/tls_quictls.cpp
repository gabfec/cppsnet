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

// TLS backend: quictls (OpenSSL 1.1.1 with the QUIC API).

#include <array>
#include <cstring>
#include <new>

#include <ngtcp2/ngtcp2_crypto_quictls.h>

#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

#include "quic/tls.hpp"

namespace scion::quic {

struct Tls {
	SSL_CTX *ctx = nullptr;
	SSL *ssl = nullptr;

	Tls() = default;
	~Tls()
	{
		SSL_free(ssl);
		SSL_CTX_free(ctx);
	}
	Tls(const Tls &) = delete;
	Tls &operator=(const Tls &) = delete;
};

void TlsDeleter::operator()(Tls *tls) const noexcept
{
	delete tls;
}

namespace {

bool load_ca(SSL_CTX *ctx, const char *pem, std::size_t len)
{
	BIO *bio = BIO_new_mem_buf(pem, static_cast<int>(len));
	X509_STORE *store = SSL_CTX_get_cert_store(ctx);
	X509 *cert;
	int count = 0;

	if (bio == nullptr) {
		return false;
	}
	while ((cert = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr)) != nullptr) {
		if (X509_STORE_add_cert(store, cert) == 1) {
			count++;
		}
		X509_free(cert);
	}
	ERR_clear_error(); // end of the PEM data
	BIO_free(bio);
	return count > 0;
}

} // namespace

Result<TlsPtr> tls_new(const scion_quic_config &config, ngtcp2_crypto_conn_ref *conn_ref)
{
	TlsPtr t(new (std::nothrow) Tls);
	if (t == nullptr) {
		return fail(SCION_ERR_MEM_ALLOC_FAIL);
	}
	const std::size_t alpn_len = std::strlen(config.alpn);
	if (alpn_len == 0 || alpn_len > 255) {
		return fail(SCION_ERR_TLS_SETUP_FAIL);
	}
	t->ctx = SSL_CTX_new(TLS_client_method());
	if (t->ctx == nullptr || ngtcp2_crypto_quictls_configure_client_context(t->ctx) != 0) {
		return fail(SCION_ERR_TLS_SETUP_FAIL);
	}
	if (config.ca_pem != nullptr) {
		if (!load_ca(t->ctx, config.ca_pem, config.ca_pem_len)) {
			return fail(SCION_ERR_TLS_SETUP_FAIL);
		}
		SSL_CTX_set_verify(t->ctx, SSL_VERIFY_PEER, nullptr);
	} else {
		SSL_CTX_set_verify(t->ctx, SSL_VERIFY_NONE, nullptr);
	}

	t->ssl = SSL_new(t->ctx);
	if (t->ssl == nullptr) {
		return fail(SCION_ERR_TLS_SETUP_FAIL);
	}
	SSL_set_app_data(t->ssl, conn_ref);
	SSL_set_connect_state(t->ssl);
	std::array<unsigned char, 256> alpn;
	alpn[0] = static_cast<unsigned char>(alpn_len);
	std::memcpy(alpn.data() + 1, config.alpn, alpn_len);
	if (SSL_set_alpn_protos(t->ssl, alpn.data(), static_cast<unsigned int>(alpn_len) + 1) != 0) {
		return fail(SCION_ERR_TLS_SETUP_FAIL);
	}
	if (config.server_name != nullptr) {
		SSL_set_tlsext_host_name(t->ssl, config.server_name);
		if (config.ca_pem != nullptr && SSL_set1_host(t->ssl, config.server_name) != 1) {
			return fail(SCION_ERR_TLS_SETUP_FAIL);
		}
	}
	return t;
}

Error tls_attach(Tls &tls, ngtcp2_conn *conn)
{
	ngtcp2_conn_set_tls_native_handle(conn, tls.ssl);
	return kOk;
}

bool tls_random(std::uint8_t *buf, std::size_t len) noexcept
{
	return RAND_bytes(buf, static_cast<int>(len)) == 1;
}

} // namespace scion::quic
