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

#include <cstdint>
#include <ctime>
#include <memory>
#include <string>
#include <vector>

#include "common/isd_as.hpp"
#include "control_plane/control_plane.hpp"
#include "control_plane/endhost/mock_server.hpp"
#include "control_plane/network.hpp"
#include "control_plane/network_trcs.hpp"
#include "control_plane/pki/cert_chain.hpp"
#include "proto/endhost/v1/path.pb-c.h"
#include "proto/endhost/v1/trust.pb-c.h"
#include "scion/scion.h"
#include "scion/scion_topology.h"
#include "testing.hpp"

namespace {

const std::string kListUnderlaysPath = "/api/scion.endhost.v1.UnderlayService/ListUnderlays";
const std::string kListSegmentsPath = "/api/scion.endhost.v1.SegmentsService/ListSegments";
const std::string kListChainsPath = "/api/scion.endhost.v1.TrustService/ListChains";
const std::string kGetTrcPath = "/api/scion.endhost.v1.TrustService/GetTrc";

// The TRCs of ISD 1 and 2, see test_network_trcs.cpp
const std::string kTrcDir = std::string(TEST_TOPOLOGY_DATA_DIR) + "/trcs";
// 2026-11-20, when the certificates of the chain of 1-ff00:0:133 are valid
constexpr std::time_t kValidTime = 1795132800;

// A topology and its network of a mock server that answers with the underlays and then with the other responses
struct EndhostNetwork {
	std::unique_ptr<MockServer> mock;
	scion_topology *topology = nullptr;
	struct scion_network *net = nullptr;

	explicit EndhostNetwork(const std::vector<MockReply> &replies)
	{
		std::vector<MockReply> all_replies{ { .path = kListUnderlaysPath, .response = mock_underlays_response(false) } };
		all_replies.insert(all_replies.end(), replies.begin(), replies.end());
		mock = std::make_unique<MockServer>(all_replies, false);

		REQUIRE(scion_topology_from_endhost_api(&topology, mock->url().c_str(), 0) == 0);
		REQUIRE(scion_network(&net, topology) == 0);
	}

	EndhostNetwork(const EndhostNetwork &) = delete;
	EndhostNetwork &operator=(const EndhostNetwork &) = delete;

	~EndhostNetwork()
	{
		scion_network_free(net);
		scion_topology_free(topology);
	}
};

template <class T> std::string packed(const T &message)
{
	std::string buf(protobuf_c_message_get_packed_size(&message.base), '\0');
	(void)protobuf_c_message_pack(&message.base, reinterpret_cast<std::uint8_t *>(buf.data()));
	return buf;
}

std::string ok_response(const std::string &body)
{
	return mock_ok_response({ reinterpret_cast<const std::uint8_t *>(body.data()), body.size() });
}

} // namespace

TEST_CASE("endhost_api: fetch_no_segments")
{
	Scion__Endhost__V1__ListSegmentsResponse response = SCION__ENDHOST__V1__LIST_SEGMENTS_RESPONSE__INIT;
	MockReply reply{ .path = kListSegmentsPath, .response = ok_response(packed(response)) };

	EndhostNetwork endhost({ reply });
	auto segments = scion::fetch_segments(*endhost.net, endhost.net->topology->ia, parse_ia("2-ff00:0:211"));
	endhost.mock->stop();

	REQUIRE(segments.has_value());
	CHECK(segments->ups.segments.empty());
	CHECK(segments->cores.segments.empty());
	CHECK(segments->downs.segments.empty());
}

TEST_CASE("endhost_api: fetch_segments_error")
{
	MockReply reply{ .path = kListSegmentsPath, .response = "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n" };

	EndhostNetwork endhost({ reply });
	auto segments = scion::fetch_segments(*endhost.net, endhost.net->topology->ia, parse_ia("2-ff00:0:211"));
	endhost.mock->stop();

	CHECK(result_code(segments) == SCION_ERR_CONTROL_SERVICE_ERROR);
}

// Answers ListChains with the chain of 1-ff00:0:133
TEST_CASE("endhost_api: fetch_chain")
{
	const std::vector<std::uint8_t> as_cert = pki_fixture("ISD1-ASff00_0_133.as.crt");
	const std::vector<std::uint8_t> ca_cert = pki_fixture("ISD1-ASff00_0_133.ca.crt");
	Scion__Endhost__V1__Chain pb_chain = SCION__ENDHOST__V1__CHAIN__INIT;
	pb_chain.as_cert = { as_cert.size(), const_cast<std::uint8_t *>(as_cert.data()) };
	pb_chain.ca_cert = { ca_cert.size(), const_cast<std::uint8_t *>(ca_cert.data()) };
	Scion__Endhost__V1__Chain *chains[] = { &pb_chain };
	Scion__Endhost__V1__ListChainsResponse response = SCION__ENDHOST__V1__LIST_CHAINS_RESPONSE__INIT;
	response.n_chains = 1;
	response.chains = chains;
	const std::string body = ok_response(packed(response));
	const std::vector<MockReply> replies{ { .path = kListChainsPath, .response = body },
		{ .path = kListChainsPath, .response = body } };

	EndhostNetwork endhost(replies);
	REQUIRE(scion_network_load_trcs(endhost.net, kTrcDir.c_str()) == 0);

	auto expected = scion::pki::cert_chain_parse(as_cert, ca_cert);
	REQUIRE(expected.has_value());
	auto chain = scion::fetch_chain(*endhost.net, expected->ia, expected->subject_key_id(), kValidTime);
	REQUIRE(chain.has_value());
	CHECK(chain->ia == expected->ia);

	// Another subject key ID
	const std::uint8_t other_key_id[] = { 1, 2, 3 };
	CHECK(result_code(scion::fetch_chain(*endhost.net, expected->ia, other_key_id, kValidTime))
		  == SCION_ERR_CERT_CHAIN_UNVERIFIED);
	endhost.mock->stop();
}

TEST_CASE("endhost_api: fetch_trc")
{
	const std::vector<std::uint8_t> trc = pki_fixture("ISD1-B1-S1.trc");
	Scion__Endhost__V1__GetTrcResponse response = SCION__ENDHOST__V1__GET_TRC_RESPONSE__INIT;
	response.trc = { trc.size(), const_cast<std::uint8_t *>(trc.data()) };
	Scion__Endhost__V1__GetTrcResponse empty_response = SCION__ENDHOST__V1__GET_TRC_RESPONSE__INIT;
	const std::vector<MockReply> replies{ { .path = kGetTrcPath, .response = ok_response(packed(response)) },
		{ .path = kGetTrcPath, .response = ok_response(packed(empty_response)) } };

	EndhostNetwork endhost(replies);

	auto fetched = scion::fetch_trc(*endhost.net, 1, 1, 1);
	REQUIRE(fetched.has_value());
	CHECK(fetched->isd == 1);
	CHECK(fetched->base == 1);
	CHECK(fetched->serial == 1);

	// The endhost API does not have the TRC
	CHECK(result_code(scion::fetch_trc(*endhost.net, 1, 1, 2)) == SCION_ERR_TRC_INVALID);
	endhost.mock->stop();
}
