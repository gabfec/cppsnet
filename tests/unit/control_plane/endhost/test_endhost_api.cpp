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
#include <cstring>
#include <ctime>
#include <memory>
#include <span>
#include <string>
#include <vector>

#include "common/isd_as.hpp"
#include "common/path_segment.hpp"
#include "control_plane/control_plane.hpp"
#include "control_plane/endhost/mock_server.hpp"
#include "control_plane/network.hpp"
#include "control_plane/network_trcs.hpp"
#include "control_plane/pki/cert_chain.hpp"
#include "proto/control_plane/v1/seg.pb-c.h"
#include "proto/crypto/v1/signed.pb-c.h"
#include "proto/endhost/v1/path.pb-c.h"
#include "proto/endhost/v1/trust.pb-c.h"
#include "proto/endhost/v1/underlay.pb-c.h"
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

// Packs the request that a reply expects
template <class T> std::vector<std::uint8_t> pack(const T &message)
{
	std::vector<std::uint8_t> buf(protobuf_c_message_get_packed_size(&message.base));
	(void)protobuf_c_message_pack(&message.base, buf.data());
	return buf;
}

template <class T> std::string packed(const T &message)
{
	const std::vector<std::uint8_t> buf = pack(message);
	return std::string(buf.begin(), buf.end());
}

std::string ok_response(const std::string &body)
{
	return mock_ok_response({ reinterpret_cast<const std::uint8_t *>(body.data()), body.size() });
}

std::vector<std::uint8_t> segments_request(scion_ia src, scion_ia dst)
{
	Scion__Endhost__V1__ListSegmentsRequest request = SCION__ENDHOST__V1__LIST_SEGMENTS_REQUEST__INIT;
	request.src_isd_as = src;
	request.dst_isd_as = dst;
	return pack(request);
}

std::vector<std::uint8_t> chains_request(scion_ia ia, std::span<const std::uint8_t> subject_key_id)
{
	Scion__Endhost__V1__Subject subject = SCION__ENDHOST__V1__SUBJECT__INIT;
	subject.isd_as = ia;
	subject.subject_key_id = { subject_key_id.size(), const_cast<std::uint8_t *>(subject_key_id.data()) };
	Scion__Endhost__V1__Subject *subjects[] = { &subject };
	Scion__Endhost__V1__ListChainsRequest request = SCION__ENDHOST__V1__LIST_CHAINS_REQUEST__INIT;
	request.n_subjects = 1;
	request.subjects = subjects;
	request.at_least_valid_since = static_cast<std::uint32_t>(kValidTime);
	request.at_least_valid_until = static_cast<std::uint32_t>(kValidTime);
	return pack(request);
}

std::vector<std::uint8_t> trc_request(scion::Isd isd, std::uint64_t base, std::uint64_t serial)
{
	Scion__Endhost__V1__GetTrcRequest request = SCION__ENDHOST__V1__GET_TRC_REQUEST__INIT;
	request.isd = isd;
	request.base_ = base;
	request.serial = serial;
	return pack(request);
}

// A topology and its network of a mock server that answers with the underlays and then with the other responses
struct EndhostNetwork {
	std::unique_ptr<MockServer> mock;
	scion_topology *topology = nullptr;
	struct scion_network *net = nullptr;

	// Over TLS with the test CA if it should
	explicit EndhostNetwork(const std::vector<MockReply> &replies, bool tls = false)
	{
		// The topology asks for the underlays of all the local ASes
		Scion__Endhost__V1__ListUnderlaysRequest request = SCION__ENDHOST__V1__LIST_UNDERLAYS_REQUEST__INIT;
		std::vector<MockReply> all_replies{
			{ .path = kListUnderlaysPath, .request = pack(request), .response = mock_underlays_response(false) }
		};
		all_replies.insert(all_replies.end(), replies.begin(), replies.end());
		if (tls) {
			mock = std::make_unique<MockServer>(all_replies, MockTls{ "server.pem" });
		} else {
			mock = std::make_unique<MockServer>(all_replies);
		}

		const std::string ca = mock_tls_file("ca.pem");
		REQUIRE(scion_topology_from_endhost_api_with_ca(&topology, mock->url().c_str(), 0, ca.c_str()) == 0);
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


} // namespace

TEST_CASE("endhost_api: fetch_no_segments")
{
	Scion__Endhost__V1__ListSegmentsResponse response = SCION__ENDHOST__V1__LIST_SEGMENTS_RESPONSE__INIT;
	MockReply reply{ .path = kListSegmentsPath,
		.request = segments_request(parse_ia("1-ff00:0:111"), parse_ia("2-ff00:0:211")),
		.response = ok_response(packed(response)) };

	EndhostNetwork endhost({ reply });
	auto segments = scion::fetch_segments(*endhost.net, endhost.net->topology->ia, parse_ia("2-ff00:0:211"));
	endhost.mock->stop();

	REQUIRE(segments.has_value());
	CHECK(segments->ups.segments.empty());
	CHECK(segments->cores.segments.empty());
	CHECK(segments->downs.segments.empty());
}

namespace {

// A path segment with one AS entry, whose segment ID tells the segments apart
struct TestSegment {
	std::uint8_t mac[6] = { 1, 2, 3, 4, 5, 6 };
	Proto__ControlPlane__V1__HopField hop_field = PROTO__CONTROL_PLANE__V1__HOP_FIELD__INIT;
	Proto__ControlPlane__V1__HopEntry hop_entry = PROTO__CONTROL_PLANE__V1__HOP_ENTRY__INIT;
	std::uint8_t body[128] = {};
	std::uint8_t header_and_body[160] = {};
	Proto__Crypto__V1__SignedMessage signed_msg = PROTO__CRYPTO__V1__SIGNED_MESSAGE__INIT;
	Proto__ControlPlane__V1__ASEntry as_entry = PROTO__CONTROL_PLANE__V1__ASENTRY__INIT;
	Proto__ControlPlane__V1__ASEntry *as_entries[1] = {};
	std::uint8_t info[32] = {};
	Proto__ControlPlane__V1__PathSegment segment = PROTO__CONTROL_PLANE__V1__PATH_SEGMENT__INIT;

	TestSegment(std::uint16_t segment_id, scion_ia ia, scion_ia next_ia)
	{
		hop_field.egress = 1;
		hop_field.exp_time = 63;
		hop_field.mac = { sizeof(mac), mac };
		hop_entry.hop_field = &hop_field;
		pack_as_entry(ia, next_ia, &hop_entry);

		as_entry.signed_ = &signed_msg;
		as_entries[0] = &as_entry;

		Proto__ControlPlane__V1__SegmentInformation segment_info = PROTO__CONTROL_PLANE__V1__SEGMENT_INFORMATION__INIT;
		segment_info.timestamp = 1;
		segment_info.segment_id = segment_id;
		segment.segment_info.data = info;
		segment.segment_info.len = proto__control_plane__v1__segment_information__pack(&segment_info, info);
		segment.n_as_entries = 1;
		segment.as_entries = as_entries;
	}

	TestSegment(const TestSegment &) = delete;
	TestSegment &operator=(const TestSegment &) = delete;

	// Packs the signed body of the AS entry, with a hop entry
	void pack_as_entry(scion_ia ia, scion_ia next_ia, Proto__ControlPlane__V1__HopEntry *entry)
	{
		Proto__ControlPlane__V1__ASEntrySignedBody signed_body = PROTO__CONTROL_PLANE__V1__ASENTRY_SIGNED_BODY__INIT;
		signed_body.isd_as = ia;
		signed_body.next_isd_as = next_ia;
		signed_body.mtu = 1472;
		signed_body.hop_entry = entry;
		Proto__Crypto__V1__HeaderAndBodyInternal hb = PROTO__CRYPTO__V1__HEADER_AND_BODY_INTERNAL__INIT;
		hb.body.data = body;
		hb.body.len = proto__control_plane__v1__asentry_signed_body__pack(&signed_body, body);

		signed_msg.header_and_body.data = header_and_body;
		signed_msg.header_and_body.len = proto__crypto__v1__header_and_body_internal__pack(&hb, header_and_body);
	}
};

// Checks that a list has the one segment of a type and an AS
void check_segments(
	const scion::PathSegmentList &segments, scion::SegmentType type, std::uint16_t segment_id, scion_ia ia)
{
	CHECK(segments.type == type);
	REQUIRE(segments.segments.size() == 1);
	CHECK(segments.segments[0].info.segment_id == segment_id);
	REQUIRE(segments.segments[0].as_entries.size() == 1);
	CHECK(segments.segments[0].as_entries[0].local == ia);
}

// Fetches the segments from src to dst from a mock endhost API that answers with a response, over https if tls is set
scion::FetchedSegments fetch_mock_segments(
	const Scion__Endhost__V1__ListSegmentsResponse &response, bool tls, scion_ia src, scion_ia dst)
{
	MockReply reply{
		.path = kListSegmentsPath, .request = segments_request(src, dst), .response = ok_response(packed(response))
	};

	EndhostNetwork endhost({ reply }, tls);
	auto segments = scion::fetch_segments(*endhost.net, src, dst);
	endhost.mock->stop();
	REQUIRE(segments.has_value());
	return std::move(*segments);
}

// The up, core and down segments of a response keep their types, see the SegmentType of seg.proto
void fetch_up_core_and_down_segments(bool tls)
{
	// A path from src through the core ASes core_1 and core_2 to dst
	const scion_ia src = parse_ia("1-ff00:0:111");
	const scion_ia core_1 = parse_ia("1-ff00:0:110");
	const scion_ia core_2 = parse_ia("2-ff00:0:210");
	const scion_ia dst = parse_ia("2-ff00:0:211");

	// A segment starts at a core AS, and its ID tells it apart from the others
	TestSegment up(0x1111, core_1, src);
	TestSegment core(0x2222, core_2, core_1);
	TestSegment down(0x3333, core_2, dst);

	Proto__ControlPlane__V1__PathSegment *ups[] = { &up.segment };
	Proto__ControlPlane__V1__PathSegment *cores[] = { &core.segment };
	Proto__ControlPlane__V1__PathSegment *downs[] = { &down.segment };
	Scion__Endhost__V1__ListSegmentsResponse response = SCION__ENDHOST__V1__LIST_SEGMENTS_RESPONSE__INIT;
	response.n_up_segments = 1;
	response.up_segments = ups;
	response.n_core_segments = 1;
	response.core_segments = cores;
	response.n_down_segments = 1;
	response.down_segments = downs;
	const scion::FetchedSegments segments = fetch_mock_segments(response, tls, src, dst);

	// Each list has the segment of its type
	check_segments(segments.ups, scion::SegmentType::Up, 0x1111, core_1);
	check_segments(segments.cores, scion::SegmentType::Core, 0x2222, core_2);
	check_segments(segments.downs, scion::SegmentType::Down, 0x3333, core_2);
}

} // namespace

TEST_CASE("endhost_api: fetch_up_core_and_down_segments")
{
	fetch_up_core_and_down_segments(false);
}

// The same over https, with the CA of the certificate of the endhost API
TEST_CASE("endhost_api: fetch_segments_over_https")
{
	fetch_up_core_and_down_segments(true);
}

// A malformed segment, which a network without TRCs does not verify, is left out, and the other segments are kept
TEST_CASE("endhost_api: fetch_malformed_segments")
{
	const scion_ia src = parse_ia("1-ff00:0:111");
	const scion_ia core_1 = parse_ia("1-ff00:0:110");
	const scion_ia dst = parse_ia("2-ff00:0:211");

	// A well-formed up segment
	TestSegment good(0x1111, core_1, src);

	// An up segment whose hop field has a MAC longer than the 6 bytes of a MAC
	TestSegment long_mac(0x2222, core_1, src);
	std::uint8_t mac[64] = {};
	long_mac.hop_field.mac = { sizeof(mac), mac };
	long_mac.pack_as_entry(core_1, src, &long_mac.hop_entry);

	// An up segment whose segment information is not a protobuf message
	TestSegment no_info(0x3333, core_1, src);
	std::memset(no_info.info, 0xff, sizeof(no_info.info));
	no_info.segment.segment_info.len = sizeof(no_info.info);

	// A down segment whose AS entry has no hop field
	TestSegment no_hop_field(0x4444, core_1, dst);
	no_hop_field.pack_as_entry(core_1, dst, nullptr);

	// The good segment is between two malformed up segments
	Proto__ControlPlane__V1__PathSegment *ups[] = { &long_mac.segment, &good.segment, &no_info.segment };
	Proto__ControlPlane__V1__PathSegment *downs[] = { &no_hop_field.segment };
	Scion__Endhost__V1__ListSegmentsResponse response = SCION__ENDHOST__V1__LIST_SEGMENTS_RESPONSE__INIT;
	response.n_up_segments = 3;
	response.up_segments = ups;
	response.n_down_segments = 1;
	response.down_segments = downs;
	const scion::FetchedSegments segments = fetch_mock_segments(response, false, src, dst);

	// Only the good segment is left
	check_segments(segments.ups, scion::SegmentType::Up, 0x1111, core_1);
	CHECK(segments.cores.segments.empty());
	CHECK(segments.downs.segments.empty());
}

TEST_CASE("endhost_api: fetch_segments_error")
{
	MockReply reply{ .path = kListSegmentsPath,
		.request = segments_request(parse_ia("1-ff00:0:111"), parse_ia("2-ff00:0:211")),
		.response = "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n" };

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

	auto expected = scion::pki::cert_chain_parse(as_cert, ca_cert);
	REQUIRE(expected.has_value());
	// Another subject key ID
	const std::uint8_t other_key_id[] = { 1, 2, 3 };
	const std::vector<MockReply> replies{
		{ .path = kListChainsPath, .request = chains_request(expected->ia, expected->subject_key_id()), .response = body },
		{ .path = kListChainsPath, .request = chains_request(expected->ia, other_key_id), .response = body }
	};

	EndhostNetwork endhost(replies);
	REQUIRE(scion_network_load_trcs(endhost.net, kTrcDir.c_str()) == 0);

	auto chain = scion::fetch_chain(*endhost.net, expected->ia, expected->subject_key_id(), kValidTime);
	REQUIRE(chain.has_value());
	CHECK(chain->ia == expected->ia);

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
	const std::vector<MockReply> replies{
		{ .path = kGetTrcPath, .request = trc_request(1, 1, 1), .response = ok_response(packed(response)) },
		{ .path = kGetTrcPath, .request = trc_request(1, 1, 2), .response = ok_response(packed(empty_response)) }
	};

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
