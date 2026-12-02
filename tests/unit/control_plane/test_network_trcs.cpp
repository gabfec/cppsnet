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

// Tests of the TRCs of a network, ported from tests/unit/control_plane/test_network_trcs.c of csnet.

#include <array>
#include <atomic>
#include <ctime>
#include <psa/crypto.h>
#include <string>
#include <sys/uio.h>
#include <thread>
#include <vector>

#include "control_plane/network.hpp"
#include "control_plane/network_trcs.hpp"
#include "control_plane/pki/cert_chain.hpp"
#include "testing.hpp"

namespace {

// The TRCs are the ones of the test fixtures of testdata/pki, ISD 1 in PEM and ISD 2 in DER. The directory also has a
// certificate, which is not loaded as it is not a .trc file.
const std::string kTrcDir = std::string(TEST_TOPOLOGY_DATA_DIR) + "/trcs";
const std::string kInvalidTrcDir = std::string(TEST_TOPOLOGY_DATA_DIR) + "/trcs_invalid";

// 2026-11-20, when the certificates of the chain of 1-ff00:0:133 are valid
constexpr std::time_t kValidTime = 1795132800;
// 2026-12-10, after its AS certificate expired
constexpr std::time_t kExpiredTime = 1796860800;

scion::pki::CertChain parse_chain()
{
	auto chain = scion::pki::cert_chain_parse(
		pki_fixture("ISD1-ASff00_0_133.as.crt"), pki_fixture("ISD1-ASff00_0_133.ca.crt"));
	REQUIRE(chain.has_value());
	return std::move(*chain);
}

} // namespace

TEST_CASE("network_trcs: load_trcs")
{
	scion::Network net;

	CHECK(scion_network_load_trcs(&net, kTrcDir.c_str()) == 0);

	REQUIRE(net.trcs != nullptr);
	REQUIRE(net.trcs->trcs.size() == 2);
	CHECK(net.trcs->trcs[0].isd + net.trcs->trcs[1].isd == 1 + 2);
}

TEST_CASE("network_trcs: load_trcs_twice")
{
	scion::Network net;

	CHECK(scion_network_load_trcs(&net, kTrcDir.c_str()) == 0);
	CHECK(scion_network_load_trcs(&net, kTrcDir.c_str()) == 0);

	REQUIRE(net.trcs != nullptr);
	CHECK(net.trcs->trcs.size() == 2);
}

TEST_CASE("network_trcs: load_trcs_missing_dir")
{
	scion::Network net;

	CHECK(scion_network_load_trcs(&net, (std::string(TEST_TOPOLOGY_DATA_DIR) + "/missing").c_str())
		  == SCION_ERR_FILE_NOT_FOUND);

	CHECK(net.trcs == nullptr);
}

TEST_CASE("network_trcs: load_trcs_invalid")
{
	scion::Network net;

	CHECK(scion_network_load_trcs(&net, kInvalidTrcDir.c_str()) == SCION_ERR_TRC_INVALID);

	CHECK(net.trcs == nullptr);
}

TEST_CASE("network_trcs: verify_chain")
{
	scion::Network net;
	CHECK(scion_network_load_trcs(&net, kTrcDir.c_str()) == 0);
	const scion::pki::CertChain chain = parse_chain();

	CHECK(scion::network_verify_chain(net, chain, kValidTime) == 0);
	CHECK(scion::network_verify_chain(net, chain, kExpiredTime) == SCION_ERR_CERT_CHAIN_UNVERIFIED);
}

TEST_CASE("network_trcs: verify_chain_without_trcs")
{
	scion::Network net;
	const scion::pki::CertChain chain = parse_chain();

	CHECK(scion::network_verify_chain(net, chain, kValidTime) == SCION_ERR_CERT_CHAIN_UNVERIFIED);
}

// A network that has the TRC that a signer refers to does not ask the control service for it
TEST_CASE("network_trcs: update_trcs_up_to_date")
{
	scion::Network net;
	CHECK(scion_network_load_trcs(&net, kTrcDir.c_str()) == 0);

	CHECK(scion::network_update_trcs(net, 1, 1, 1, kValidTime) == 0);

	CHECK(net.trcs->trcs.size() == 2);
}

TEST_CASE("network_trcs: update_trcs_trust_reset")
{
	scion::Network net;
	CHECK(scion_network_load_trcs(&net, kTrcDir.c_str()) == 0);

	CHECK(scion::network_update_trcs(net, 1, 2, 2, kValidTime) == SCION_ERR_TRC_INVALID);
	CHECK(scion::network_update_trcs(net, 3, 1, 2, kValidTime) == SCION_ERR_TRC_INVALID);

	CHECK(net.trcs->trcs.size() == 2);
}

TEST_CASE("network_trcs: update_trcs_without_trcs")
{
	scion::Network net;

	CHECK(scion::network_update_trcs(net, 1, 1, 2, kValidTime) == SCION_ERR_TRC_INVALID);
}

namespace {

constexpr std::size_t kNumThreads = 8;
constexpr std::size_t kNumRounds = 20;

// What each client thread of the e2e test server_with_multiple_clients does: load the TRCs into its own network, verify
// a certificate chain against them and a signature with the chain. The message is signed with the key of the AS
// certificate (ECDSA with SHA-256). Returns whether something failed (doctest is not used outside the main thread).
bool load_and_verify(const std::atomic<bool> &start, const std::vector<std::uint8_t> &as_cert,
	const std::vector<std::uint8_t> &ca_cert, std::vector<std::uint8_t> &message,
	const std::vector<std::uint8_t> &signature)
{
	while (!start.load()) {
	}

	scion::Network net;
	if (scion_network_load_trcs(&net, kTrcDir.c_str()) != 0) {
		return true;
	}
	auto chain = scion::pki::cert_chain_parse(as_cert, ca_cert);
	if (!chain) {
		return true;
	}
	if (scion::network_verify_chain(net, *chain, kValidTime) != 0) {
		return true;
	}
	const iovec part = { message.data(), message.size() };
	return scion::pki::cert_chain_verify_signature(*chain,
			   static_cast<int>(scion::pki::SignatureAlgorithm::EcdsaWithSha256), { &part, 1 }, signature)
		!= 0;
}

} // namespace

// Several threads initialize PSA, load TRCs and verify at the same time. Each round starts from an uninitialized PSA,
// as the first initialization is the one that races.
TEST_CASE("network_trcs: load_and_verify_concurrently")
{
	const std::vector<std::uint8_t> as_cert = pki_fixture("ISD1-ASff00_0_133.as.crt");
	const std::vector<std::uint8_t> ca_cert = pki_fixture("ISD1-ASff00_0_133.ca.crt");
	std::vector<std::uint8_t> message = pki_fixture("message");
	const std::vector<std::uint8_t> signature = pki_fixture("message.sig");

	std::size_t num_failed = 0;
	for (std::size_t round = 0; round < kNumRounds; round++) {
		mbedtls_psa_crypto_free();

		std::atomic<bool> start = false;
		std::array<bool, kNumThreads> failed{};
		std::array<std::thread, kNumThreads> threads;
		for (std::size_t i = 0; i < kNumThreads; i++) {
			threads[i] = std::thread([&, i] { failed[i] = load_and_verify(start, as_cert, ca_cert, message, signature); });
		}
		start = true;
		for (std::size_t i = 0; i < kNumThreads; i++) {
			threads[i].join();
			num_failed += failed[i] ? 1 : 0;
		}
	}

	CHECK(num_failed == 0);
}
