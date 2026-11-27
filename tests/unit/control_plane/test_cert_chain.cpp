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

// Tests of the certificate chains, ported from tests/unit/control_plane/test_cert_chain.c of csnet. The fixtures are
// the ones of test_trc.cpp.

#include <array>
#include <cstdint>
#include <ctime>
#include <sys/uio.h>
#include <vector>

#include "control_plane/pki/cert_chain.hpp"
#include "control_plane/pki/trc.hpp"
#include "testing.hpp"

namespace {

// 2026-11-20
constexpr std::time_t kValidTime = 1795132800;
// 2026-12-10
constexpr std::time_t kExpiredTime = 1796860800;
// 2026-11-11 15:00
constexpr std::time_t kEarlyTime = 1794409200;

scion::pki::CertChain parse_chain()
{
	auto chain = scion::pki::cert_chain_parse(
		pki_fixture("ISD1-ASff00_0_133.as.crt"), pki_fixture("ISD1-ASff00_0_133.ca.crt"));
	REQUIRE(chain.has_value());
	return std::move(*chain);
}

scion::pki::Trc parse_trc(const char *name)
{
	auto trc = scion::pki::trc_parse(pki_fixture(name));
	REQUIRE(trc.has_value());
	return std::move(*trc);
}

} // namespace

TEST_CASE("cert_chain: cert_chain_parse")
{
	const scion::pki::CertChain chain = parse_chain();

	CHECK(chain.ia == 0x1ff0000000133);
}

TEST_CASE("cert_chain: cert_chain_parse_swapped")
{
	auto chain = scion::pki::cert_chain_parse(
		pki_fixture("ISD1-ASff00_0_133.ca.crt"), pki_fixture("ISD1-ASff00_0_133.as.crt"));
	REQUIRE_FALSE(chain.has_value());
	CHECK(chain.error() == SCION_ERR_CERT_INVALID);
}

TEST_CASE("cert_chain: cert_chain_verify")
{
	const scion::pki::Trc trc = parse_trc("ISD1-B1-S1.trc");
	const scion::pki::CertChain chain = parse_chain();

	CHECK(scion::pki::cert_chain_verify(chain, trc, kValidTime) == 0);
	CHECK(scion::pki::cert_chain_verify(chain, trc, kExpiredTime) == SCION_ERR_CERT_CHAIN_UNVERIFIED);
	CHECK(scion::pki::cert_chain_verify(chain, trc, kEarlyTime) == SCION_ERR_CERT_CHAIN_UNVERIFIED);
}

TEST_CASE("cert_chain: cert_chain_verify_other_isd")
{
	const scion::pki::Trc trc = parse_trc("ISD2-B1-S1.trc");
	const scion::pki::CertChain chain = parse_chain();

	CHECK(scion::pki::cert_chain_verify(chain, trc, kValidTime) == SCION_ERR_CERT_CHAIN_UNVERIFIED);
}

// The message is signed in two parts, as a signature of the control plane covers the signed message and the data that
// is associated with it.
TEST_CASE("cert_chain: cert_chain_verify_signature")
{
	const scion::pki::CertChain chain = parse_chain();
	std::vector<std::uint8_t> message = pki_fixture("message");
	const std::vector<std::uint8_t> signature = pki_fixture("message.sig");
	const std::array<iovec, 2> parts = { iovec{ message.data(), 5 }, iovec{ message.data() + 5, message.size() - 5 } };

	CHECK(scion::pki::cert_chain_verify_signature(
			  chain, static_cast<int>(scion::pki::SignatureAlgorithm::EcdsaWithSha256), parts, signature)
		  == 0);
}

TEST_CASE("cert_chain: cert_chain_verify_signature_other_message")
{
	const scion::pki::CertChain chain = parse_chain();
	std::vector<std::uint8_t> message = pki_fixture("message");
	const std::vector<std::uint8_t> signature = pki_fixture("message.sig");
	const std::array<iovec, 1> part = { iovec{ message.data(), message.size() - 1 } };

	CHECK(scion::pki::cert_chain_verify_signature(
			  chain, static_cast<int>(scion::pki::SignatureAlgorithm::EcdsaWithSha256), part, signature)
		  == SCION_ERR_SIGNATURE_INVALID);
}

TEST_CASE("cert_chain: cert_chain_verify_signature_other_algorithm")
{
	const scion::pki::CertChain chain = parse_chain();
	std::vector<std::uint8_t> message = pki_fixture("message");
	const std::vector<std::uint8_t> signature = pki_fixture("message.sig");
	const std::array<iovec, 1> part = { iovec{ message.data(), message.size() } };

	CHECK(scion::pki::cert_chain_verify_signature(
			  chain, static_cast<int>(scion::pki::SignatureAlgorithm::EcdsaWithSha384), part, signature)
		  == SCION_ERR_SIGNATURE_INVALID);
}
