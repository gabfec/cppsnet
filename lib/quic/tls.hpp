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

// The TLS backend of the QUIC client: one implementation per TLS library (tls_quictls.cpp, tls_picotls.cpp), selected
// at build time. Everything else in quic.cpp is independent of the TLS library (lib/quic/tls.h of csnet).

#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>

#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>

#include "error.hpp"
#include "scion/scion_quic.h"

namespace scion::quic {

/** The TLS state of a client connection, defined by the backend. */
struct Tls;

struct TlsDeleter {
	void operator()(Tls *tls) const noexcept;
};

using TlsPtr = std::unique_ptr<Tls, TlsDeleter>;

/**
 * Creates the TLS state of a client connection: ALPN, SNI and, if config.ca_pem is set, server verification. conn_ref
 * is what the ngtcp2 crypto backend uses to find the ngtcp2_conn. Errors: SCION_ERR_TLS_SETUP_FAIL,
 * SCION_ERR_MEM_ALLOC_FAIL.
 */
[[nodiscard]] Result<TlsPtr> tls_new(const scion_quic_config &config, ngtcp2_crypto_conn_ref *conn_ref);

/** Binds the TLS state to the QUIC connection (ngtcp2_conn_set_tls_native_handle). Called once conn exists. */
[[nodiscard]] Error tls_attach(Tls &tls, ngtcp2_conn *conn);

/** Cryptographically secure random bytes (connection IDs, tokens). Returns false on failure. */
[[nodiscard]] bool tls_random(std::uint8_t *buf, std::size_t len) noexcept;

} // namespace scion::quic
