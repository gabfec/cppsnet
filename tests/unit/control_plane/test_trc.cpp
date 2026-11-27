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

// Tests of the TRCs, ported from tests/unit/control_plane/test_trc.c of csnet.

// The fixtures come from the default topology of scion-testnet, generated on 2026-11-11 15:14:24: the TRCs of ISD 1
// and 2, the certificate chain of 1-ff00:0:133 and a message signed with the key of its AS certificate (ECDSA with
// SHA-256). The AS certificate is valid until 2026-12-09 15:15:24, the other certificates and the TRCs until 2028.

// The TRC updates come from a test ISD with the core ASes 1-ff00:0:110 and 1-ff00:0:120, generated with scion-pki
// testcrypto and updated with its scenarios: S2 is a regular update that changes the root and regular voting
// certificates, S3 a regular update that changes none, and S4 a sensitive update that changes all of them. The other
// updates are signed and combined with scion-pki trc: S2 without the acknowledgments of the changed root certificates,
// and S4 with the vote of only one of the two sensitive voters that it lists.

#include <cstdint>
#include <vector>

#include "control_plane/pki/trc.hpp"
#include "testing.hpp"

using scion::pki::Trc;

namespace {

Trc parse_trc(const char *name)
{
	auto trc = scion::pki::trc_parse(pki_fixture(name));
	REQUIRE(trc.has_value());
	return std::move(*trc);
}

} // namespace

TEST_CASE("trc: trc_parse")
{
	const Trc trc = parse_trc("ISD1-B1-S1.trc");

	CHECK(trc.isd == 1);
	CHECK(trc.base == 1);
	CHECK(trc.serial == 1);
	CHECK(trc.not_before == 1794410064); // 2026-11-11 15:14:24
	CHECK(trc.not_after == 1833290064); // 2028-02-04 15:14:24
	CHECK(trc.grace_period == 0);
	CHECK_FALSE(trc.no_trust_reset);
	CHECK(trc.quorum == 2);

	// The root certificates of the core ASes 1-ff00:0:110, 1-ff00:0:120 and 1-ff00:0:130
	std::size_t num_roots = 0;
	for (const mbedtls_x509_crt *root = trc.roots.get(); root != nullptr; root = root->next) {
		num_roots++;
	}
	CHECK(num_roots == 3);
}

TEST_CASE("trc: trc_parse_truncated")
{
	std::vector<std::uint8_t> data = pki_fixture("ISD1-B1-S1.trc");
	data.pop_back();

	auto trc = scion::pki::trc_parse(data);
	REQUIRE_FALSE(trc.has_value());
	CHECK(trc.error() == SCION_ERR_TRC_INVALID);
}

TEST_CASE("trc: trc_parse_certificate")
{
	auto trc = scion::pki::trc_parse(pki_fixture("ISD1-ASff00_0_133.as.crt"));
	REQUIRE_FALSE(trc.has_value());
	CHECK(trc.error() == SCION_ERR_TRC_INVALID);
}

TEST_CASE("trc: trc_verify_update_regular")
{
	const Trc s1 = parse_trc("updates/ISD1-B1-S1.trc");
	const Trc s2 = parse_trc("updates/ISD1-B1-S2.trc");
	const Trc s3 = parse_trc("updates/ISD1-B1-S3.trc");

	CHECK(scion::pki::trc_verify_update(s2, s1) == 0);
	CHECK(scion::pki::trc_verify_update(s3, s2) == 0);
}

TEST_CASE("trc: trc_verify_update_sensitive")
{
	const Trc s3 = parse_trc("updates/ISD1-B1-S3.trc");
	const Trc s4 = parse_trc("updates/ISD1-B1-S4.trc");

	CHECK(scion::pki::trc_verify_update(s4, s3) == 0);
}

TEST_CASE("trc: trc_verify_update_not_successor")
{
	const Trc s1 = parse_trc("updates/ISD1-B1-S1.trc");
	const Trc s2 = parse_trc("updates/ISD1-B1-S2.trc");
	const Trc s3 = parse_trc("updates/ISD1-B1-S3.trc");
	const Trc other_isd = parse_trc("ISD2-B1-S1.trc");

	CHECK(scion::pki::trc_verify_update(s3, s1) == SCION_ERR_TRC_INVALID);
	CHECK(scion::pki::trc_verify_update(s1, s2) == SCION_ERR_TRC_INVALID);
	CHECK(scion::pki::trc_verify_update(s2, other_isd) == SCION_ERR_TRC_INVALID);
}

TEST_CASE("trc: trc_verify_update_missing_root_ack")
{
	const Trc s1 = parse_trc("updates/ISD1-B1-S1.trc");
	const Trc s2 = parse_trc("updates/ISD1-B1-S2.no-root-ack.trc");

	CHECK(scion::pki::trc_verify_update(s2, s1) == SCION_ERR_TRC_INVALID);
}

TEST_CASE("trc: trc_verify_update_missing_vote")
{
	const Trc s3 = parse_trc("updates/ISD1-B1-S3.trc");
	const Trc s4 = parse_trc("updates/ISD1-B1-S4.one-vote.trc");

	CHECK(scion::pki::trc_verify_update(s4, s3) == SCION_ERR_TRC_INVALID);
}

// The last byte of the TRC is the last byte of the signature of its last signer
TEST_CASE("trc: trc_verify_update_invalid_signature")
{
	std::vector<std::uint8_t> tampered = pki_fixture("updates/ISD1-B1-S2.trc");
	tampered.back() ^= 1;
	const Trc s1 = parse_trc("updates/ISD1-B1-S1.trc");
	auto s2 = scion::pki::trc_parse(tampered);
	REQUIRE(s2.has_value());

	CHECK(scion::pki::trc_verify_update(*s2, s1) == SCION_ERR_TRC_INVALID);
}
