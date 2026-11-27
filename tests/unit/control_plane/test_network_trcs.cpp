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

#include <ctime>
#include <string>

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
