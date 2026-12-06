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

#include <arpa/inet.h>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <netinet/in.h>
#include <string>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>
#include <zlib.h>

#include "common/isd_as.hpp"
#include "common/path_segment.hpp"
#include "control_plane/control_plane.hpp"
#include "control_plane/control_service/control_service.hpp"
#include "control_plane/control_service/mock_control_service.hpp"
#include "control_plane/network.hpp"
#include "control_plane/network_trcs.hpp"
#include "control_plane/pki/cert_chain.hpp"
#include "proto/control_plane/v1/cppki.pb-c.h"
#include "control_plane/segment.hpp"
#include "control_plane/topology.hpp"
#include "proto/control_plane/v1/seg.pb-c.h"
#include "scion/scion.h"
#include "testing.hpp"

namespace {

void check_split(const scion::SplitSegments &actual, const scion::SplitSegments &expected)
{
	CHECK(actual.has_up == expected.has_up);
	if (expected.has_up) {
		CHECK(actual.up_src == expected.up_src);
		CHECK(actual.up_dst == expected.up_dst);
	}

	CHECK(actual.has_core == expected.has_core);
	if (expected.has_core) {
		CHECK(actual.core_src == expected.core_src);
		CHECK(actual.core_dst == expected.core_dst);
	}

	CHECK(actual.has_down == expected.has_down);
	if (expected.has_down) {
		CHECK(actual.down_src == expected.down_src);
		CHECK(actual.down_dst == expected.down_dst);
	}
}

scion::SplitSegments split(scion_ia src, bool src_is_core, scion_ia dst, bool dst_is_core)
{
	auto result = scion::split_segments(src, src_is_core, dst, dst_is_core);
	REQUIRE(result.has_value());
	return *result;
}

} // namespace

// Case (1): source and destination are the same AS - no segments needed.
TEST_CASE("control_service: split_segments_same_as")
{
	scion_ia as = parse_ia("1-ff00:0:110");

	check_split(split(as, false, as, false), scion::SplitSegments{});
}

// Case (2): both ASes are core, regardless of ISD - a single CORE segment.
TEST_CASE("control_service: split_segments_both_core")
{
	scion_ia src = parse_ia("1-ff00:0:110");
	scion_ia dst = parse_ia("1-ff00:0:120");

	scion::SplitSegments expected;
	expected.has_core = true;
	expected.core_src = src;
	expected.core_dst = dst;
	check_split(split(src, true, dst, true), expected);
}

// Case (3): same ISD, only the source is core - CORE then DOWN.
TEST_CASE("control_service: split_segments_same_isd_src_core")
{
	scion_ia src = parse_ia("1-ff00:0:110");
	scion_ia dst = parse_ia("1-ff00:0:120");
	scion_ia wildcard = scion::ia_to_wildcard(src);

	scion::SplitSegments expected;
	expected.has_core = true;
	expected.core_src = src;
	expected.core_dst = wildcard;
	expected.has_down = true;
	expected.down_src = wildcard;
	expected.down_dst = dst;
	check_split(split(src, true, dst, false), expected);
}

// Case (4): same ISD, only the destination is core - UP then CORE.
TEST_CASE("control_service: split_segments_same_isd_dst_core")
{
	scion_ia src = parse_ia("1-ff00:0:110");
	scion_ia dst = parse_ia("1-ff00:0:120");
	scion_ia wildcard = scion::ia_to_wildcard(src);

	scion::SplitSegments expected;
	expected.has_up = true;
	expected.up_src = src;
	expected.up_dst = wildcard;
	expected.has_core = true;
	expected.core_src = wildcard;
	expected.core_dst = dst;
	check_split(split(src, false, dst, true), expected);
}

// Case (5): same ISD, neither is core - UP, CORE, then DOWN.
TEST_CASE("control_service: split_segments_same_isd_neither_core")
{
	scion_ia src = parse_ia("1-ff00:0:110");
	scion_ia dst = parse_ia("1-ff00:0:120");
	scion_ia wildcard = scion::ia_to_wildcard(src);

	scion::SplitSegments expected;
	expected.has_up = true;
	expected.up_src = src;
	expected.up_dst = wildcard;
	expected.has_core = true;
	expected.core_src = wildcard;
	expected.core_dst = wildcard;
	expected.has_down = true;
	expected.down_src = wildcard;
	expected.down_dst = dst;
	check_split(split(src, false, dst, false), expected);
}

// Case (6): different ISDs, only the source is core - CORE then DOWN, bounded by the destination ISD's wildcard.
TEST_CASE("control_service: split_segments_diff_isd_src_core")
{
	scion_ia src = parse_ia("1-ff00:0:110");
	scion_ia dst = parse_ia("2-ff00:0:220");
	scion_ia dst_wildcard = scion::ia_to_wildcard(dst);

	scion::SplitSegments expected;
	expected.has_core = true;
	expected.core_src = src;
	expected.core_dst = dst_wildcard;
	expected.has_down = true;
	expected.down_src = dst_wildcard;
	expected.down_dst = dst;
	check_split(split(src, true, dst, false), expected);
}

// Case (7): different ISDs, only the destination is core - UP then CORE, bounded by the source ISD's wildcard.
TEST_CASE("control_service: split_segments_diff_isd_dst_core")
{
	scion_ia src = parse_ia("1-ff00:0:110");
	scion_ia dst = parse_ia("2-ff00:0:220");
	scion_ia src_wildcard = scion::ia_to_wildcard(src);

	scion::SplitSegments expected;
	expected.has_up = true;
	expected.up_src = src;
	expected.up_dst = src_wildcard;
	expected.has_core = true;
	expected.core_src = src_wildcard;
	expected.core_dst = dst;
	check_split(split(src, false, dst, true), expected);
}

// Case (8): different ISDs, neither is core - UP, CORE, then DOWN, each bounded by its own ISD's wildcard.
TEST_CASE("control_service: split_segments_diff_isd_neither_core")
{
	scion_ia src = parse_ia("1-ff00:0:110");
	scion_ia dst = parse_ia("2-ff00:0:220");
	scion_ia src_wildcard = scion::ia_to_wildcard(src);
	scion_ia dst_wildcard = scion::ia_to_wildcard(dst);

	scion::SplitSegments expected;
	expected.has_up = true;
	expected.up_src = src;
	expected.up_dst = src_wildcard;
	expected.has_core = true;
	expected.core_src = src_wildcard;
	expected.core_dst = dst_wildcard;
	expected.has_down = true;
	expected.down_src = dst_wildcard;
	expected.down_dst = dst;
	check_split(split(src, false, dst, false), expected);
}

namespace {

// Starts listening on a free port of the loopback interface.
int listen_on_loopback(sockaddr_in *addr)
{
	int fd = socket(AF_INET, SOCK_STREAM, 0);
	REQUIRE(fd >= 0);

	std::memset(addr, 0, sizeof(*addr));
	addr->sin_family = AF_INET;
	addr->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	REQUIRE(bind(fd, reinterpret_cast<sockaddr *>(addr), sizeof(*addr)) == 0);
	REQUIRE(listen(fd, 1) == 0);

	socklen_t addr_len = sizeof(*addr);
	REQUIRE(getsockname(fd, reinterpret_cast<sockaddr *>(addr), &addr_len) == 0);
	return fd;
}

scion::Topology control_service_topology(const sockaddr_in &addr)
{
	scion::Topology topology;
	std::memcpy(&topology.cs_addr, &addr, sizeof(addr));
	topology.cs_addr_len = sizeof(addr);
	topology.control_plane = &scion::kControlService;
	return topology;
}

// Starts a control service in a child process that answers one connection with the reply (if any) and closes it.
pid_t start_control_service(int listen_fd, const char *reply)
{
	pid_t pid = fork();
	REQUIRE(pid >= 0);
	if (pid == 0) {
		int fd = accept(listen_fd, nullptr, nullptr);
		if (fd >= 0 && reply != nullptr) {
			ssize_t ignored = write(fd, reply, std::strlen(reply));
			(void)ignored;
		}
		if (fd >= 0) {
			close(fd);
		}
		_exit(0);
	}
	return pid;
}

// Looks up the segments with a network without TRCs, so the segments are not verified.
scion::Result<scion::PathSegmentList> lookup_unverified(const scion::Topology &topology, scion_ia src, scion_ia dst)
{
	scion::Network network;
	network.topology = &topology;
	return scion::path_segments_lookup(network, src, dst);
}

// A fetch of the segments fails with the expected error at its first request to the control service
void check_requests_fail(const sockaddr_in &addr, int expected)
{
	scion::Topology topology = control_service_topology(addr);
	topology.ia = parse_ia("1-ff00:0:111");
	scion::Network network;
	network.topology = &topology;

	auto segments = scion::fetch_segments(network, topology.ia, parse_ia("1-ff00:0:112"));
	REQUIRE(!segments.has_value());
	CHECK(segments.error() == expected);
}

} // namespace

TEST_CASE("control_service: requests_control_service_not_reachable")
{
	// Nothing listens on the port after the listening socket is closed.
	sockaddr_in addr;
	close(listen_on_loopback(&addr));

	check_requests_fail(addr, SCION_ERR_CONTROL_SERVICE_CONNECT_FAIL);
}

TEST_CASE("control_service: requests_control_service_closes_connection")
{
	sockaddr_in addr;
	int listen_fd = listen_on_loopback(&addr);

	pid_t pid = start_control_service(listen_fd, nullptr);
	check_requests_fail(addr, SCION_ERR_CONTROL_SERVICE_REQUEST_FAIL);
	waitpid(pid, nullptr, 0);
	close(listen_fd);
}

TEST_CASE("control_service: requests_control_service_sends_garbage")
{
	sockaddr_in addr;
	int listen_fd = listen_on_loopback(&addr);

	const char *reply = "this is not http/2, it is some plain text of a server";
	pid_t pid = start_control_service(listen_fd, reply);
	check_requests_fail(addr, SCION_ERR_CONTROL_SERVICE_REQUEST_FAIL);
	waitpid(pid, nullptr, 0);
	close(listen_fd);
}

namespace {

constexpr const char kSegmentsPath[] = "/proto.control_plane.v1.SegmentLookupService/Segments";
constexpr const char kChainsPath[] = "/proto.control_plane.v1.TrustMaterialService/Chains";
constexpr const char kTrcPath[] = "/proto.control_plane.v1.TrustMaterialService/TRC";
constexpr int kGrpcUnknown = 2;
constexpr int kGrpcUnavailable = 14;
// The type of the core segments in a SegmentsResponse
constexpr int kCoreSegment = 3;
// The TRCs of ISD 1 and 2, see test_network_trcs.cpp
const std::string kTrcDir = std::string(TEST_TOPOLOGY_DATA_DIR) + "/trcs";
// 2026-11-20, when the certificates of the chain of 1-ff00:0:133 are valid
constexpr std::time_t kValidTime = 1795132800;

template <class T> std::vector<std::uint8_t> pack(const T &message)
{
	std::vector<std::uint8_t> buf(protobuf_c_message_get_packed_size(&message.base));
	(void)protobuf_c_message_pack(&message.base, buf.data());
	return buf;
}

// Packs a segment request
std::vector<std::uint8_t> segments_request(scion_ia src, scion_ia dst)
{
	Proto__ControlPlane__V1__SegmentsRequest request = PROTO__CONTROL_PLANE__V1__SEGMENTS_REQUEST__INIT;
	request.src_isd_as = src;
	request.dst_isd_as = dst;
	return pack(request);
}

// A network whose topology has a mock control service
struct CsNetwork {
	scion::Topology topology;
	scion::Network network;

	CsNetwork(scion_ia ia, const sockaddr_in &addr) : topology(control_service_topology(addr))
	{
		topology.ia = ia;
		network.topology = &topology;
	}
};

} // namespace

// A non-core AS asks whether the destination in another ISD is a core AS, and then for the up, core and down segments
TEST_CASE("control_service: fetch_segments_to_other_isd")
{
	const scion_ia src = parse_ia("1-ff00:0:111");
	const scion_ia dst = parse_ia("2-ff00:0:211");
	const scion_ia src_wildcard = scion::ia_to_wildcard(src);
	const scion_ia dst_wildcard = scion::ia_to_wildcard(dst);

	MockControlService cs({
		// The destination is not a core AS
		{ .path = kSegmentsPath, .request = segments_request(src_wildcard, dst), .grpc_status = kGrpcUnknown },
		{ .path = kSegmentsPath, .request = segments_request(src, src_wildcard) },
		{ .path = kSegmentsPath, .request = segments_request(src_wildcard, dst_wildcard) },
		{ .path = kSegmentsPath, .request = segments_request(dst_wildcard, dst) },
	});
	CsNetwork net(src, cs.address());

	auto segments = scion::fetch_segments(net.network, src, dst);
	cs.stop();

	REQUIRE(segments.has_value());
	CHECK(segments->ups.segments.empty());
	CHECK(segments->cores.segments.empty());
	CHECK(segments->downs.segments.empty());
}

// A non-core AS learns from a compressed answer that the destination in its ISD is a core AS, and then asks for the up
// and core segments
TEST_CASE("control_service: fetch_segments_to_core_as")
{
	const scion_ia src = parse_ia("1-ff00:0:111");
	const scion_ia dst = parse_ia("1-ff00:0:120");
	const scion_ia wildcard = scion::ia_to_wildcard(src);

	Proto__ControlPlane__V1__SegmentsResponse__Segments core_segments
		= PROTO__CONTROL_PLANE__V1__SEGMENTS_RESPONSE__SEGMENTS__INIT;
	Proto__ControlPlane__V1__SegmentsResponse__SegmentsEntry entry
		= PROTO__CONTROL_PLANE__V1__SEGMENTS_RESPONSE__SEGMENTS_ENTRY__INIT;
	entry.key = kCoreSegment;
	entry.value = &core_segments;
	Proto__ControlPlane__V1__SegmentsResponse__SegmentsEntry *entries[] = { &entry };
	Proto__ControlPlane__V1__SegmentsResponse response = PROTO__CONTROL_PLANE__V1__SEGMENTS_RESPONSE__INIT;
	response.n_segments = 1;
	response.segments = entries;

	MockControlService cs({
		{ .path = kSegmentsPath,
			.request = segments_request(wildcard, dst),
			.message = pack(response),
			.gzip = true },
		{ .path = kSegmentsPath, .request = segments_request(src, wildcard) },
		{ .path = kSegmentsPath, .request = segments_request(wildcard, dst) },
	});
	CsNetwork net(src, cs.address());

	auto segments = scion::fetch_segments(net.network, src, dst);
	cs.stop();

	REQUIRE(segments.has_value());
	CHECK(segments->ups.segments.size() + segments->cores.segments.size() + segments->downs.segments.size() == 0);
}

TEST_CASE("control_service: fetch_segments_error")
{
	MockControlService cs({
		{ .path = kSegmentsPath, .grpc_status = kGrpcUnknown },
		{ .path = kSegmentsPath, .grpc_status = kGrpcUnavailable },
	});
	const scion_ia src = parse_ia("1-ff00:0:111");
	CsNetwork net(src, cs.address());

	auto segments = scion::fetch_segments(net.network, src, parse_ia("2-ff00:0:211"));
	cs.stop();

	CHECK(result_code(segments) == SCION_ERR_CONTROL_SERVICE_ERROR);
}

// The control service is gone after the core check
TEST_CASE("control_service: fetch_segments_control_service_gone")
{
	MockControlService cs({ { .path = kSegmentsPath, .grpc_status = kGrpcUnknown } });
	const scion_ia src = parse_ia("1-ff00:0:111");
	CsNetwork net(src, cs.address());

	auto segments = scion::fetch_segments(net.network, src, parse_ia("2-ff00:0:211"));
	cs.stop();

	CHECK(result_code(segments) == SCION_ERR_CONTROL_SERVICE_CONNECT_FAIL);
}

// The answer to a segment lookup is not a SegmentsResponse
TEST_CASE("control_service: fetch_segments_invalid_answer")
{
	MockControlService cs({
		{ .path = kSegmentsPath, .grpc_status = kGrpcUnknown },
		{ .path = kSegmentsPath, .message = std::vector<std::uint8_t>{ 0xff, 0xff, 0xff } },
	});
	const scion_ia src = parse_ia("1-ff00:0:111");
	CsNetwork net(src, cs.address());

	auto segments = scion::fetch_segments(net.network, src, parse_ia("2-ff00:0:211"));
	cs.stop();

	CHECK(result_code(segments) == SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID);
}

// Answers the request for the chain of 1-ff00:0:133
TEST_CASE("control_service: fetch_chain")
{
	const std::vector<std::uint8_t> as_cert = pki_fixture("ISD1-ASff00_0_133.as.crt");
	const std::vector<std::uint8_t> ca_cert = pki_fixture("ISD1-ASff00_0_133.ca.crt");
	Proto__ControlPlane__V1__Chain pb_chain = PROTO__CONTROL_PLANE__V1__CHAIN__INIT;
	pb_chain.as_cert = { as_cert.size(), const_cast<std::uint8_t *>(as_cert.data()) };
	pb_chain.ca_cert = { ca_cert.size(), const_cast<std::uint8_t *>(ca_cert.data()) };
	Proto__ControlPlane__V1__Chain *chains[] = { &pb_chain };
	Proto__ControlPlane__V1__ChainsResponse response = PROTO__CONTROL_PLANE__V1__CHAINS_RESPONSE__INIT;
	response.n_chains = 1;
	response.chains = chains;
	const std::vector<std::uint8_t> message = pack(response);

	auto expected = scion::pki::cert_chain_parse(as_cert, ca_cert);
	REQUIRE(expected.has_value());

	MockControlService cs({ { .path = kChainsPath, .message = message }, { .path = kChainsPath, .message = message } });
	CsNetwork net(parse_ia("1-ff00:0:111"), cs.address());
	REQUIRE(scion::network_load_trcs(net.network, kTrcDir.c_str()) == 0);

	auto chain = scion::fetch_chain(net.network, expected->ia, expected->subject_key_id(), kValidTime);
	REQUIRE(chain.has_value());
	CHECK(chain->ia == expected->ia);

	// Another subject key ID
	const std::uint8_t other_key_id[] = { 1, 2, 3 };
	CHECK(result_code(scion::fetch_chain(net.network, expected->ia, other_key_id, kValidTime))
		  == SCION_ERR_CERT_CHAIN_UNVERIFIED);
	cs.stop();
}

TEST_CASE("control_service: fetch_trc")
{
	Proto__ControlPlane__V1__TRCRequest request = PROTO__CONTROL_PLANE__V1__TRCREQUEST__INIT;
	request.isd = 1;
	request.base_number = 1;
	request.serial = 1;

	const std::vector<std::uint8_t> trc = pki_fixture("ISD1-B1-S1.trc");
	Proto__ControlPlane__V1__TRCResponse response = PROTO__CONTROL_PLANE__V1__TRCRESPONSE__INIT;
	response.trc = { trc.size(), const_cast<std::uint8_t *>(trc.data()) };

	MockControlService cs({
		{ .path = kTrcPath, .request = pack(request), .message = pack(response) },
		// The control service does not have the TRC, and answers with an empty one
		{ .path = kTrcPath },
		// The control service does not implement the request
		{ .path = "/proto.control_plane.v1.TrustMaterialService/Other" },
	});
	CsNetwork net(parse_ia("1-ff00:0:111"), cs.address());

	auto fetched = scion::fetch_trc(net.network, 1, 1, 1);
	REQUIRE(fetched.has_value());
	CHECK(fetched->isd == 1);
	CHECK(fetched->base == 1);
	CHECK(fetched->serial == 1);

	CHECK(result_code(scion::fetch_trc(net.network, 1, 1, 2)) == SCION_ERR_TRC_INVALID);
	CHECK(result_code(scion::fetch_trc(net.network, 1, 1, 3)) == SCION_ERR_CONTROL_SERVICE_ERROR);
	cs.stop();
}

// ---- tests with a fake control service that speaks HTTP/2 ----

namespace {

using Bytes = std::vector<std::uint8_t>;

void append(Bytes &out, const std::uint8_t *data, std::size_t len)
{
	out.insert(out.end(), data, data + len);
}

Bytes pack_message(const ProtobufCMessage *message)
{
	Bytes out(protobuf_c_message_get_packed_size(message));
	protobuf_c_message_pack(message, out.data());
	return out;
}

ProtobufCBinaryData binary(const Bytes &bytes)
{
	return { bytes.size(), const_cast<std::uint8_t *>(bytes.data()) };
}

// The result of building a response of the control service.
struct ResponseSpec {
	// The type of the segments (1 UP, 2 DOWN, 3 CORE)
	int type = 1;
	// Whether the segment has a peering entry and a static info extension
	bool full = true;
	// Whether there are segments in the response at all
	bool with_segments = true;
};

// Builds a SegmentsResponse with one segment of one AS entry.
Bytes build_segments_response(const ResponseSpec &spec)
{
	const std::uint8_t mac[6] = { 1, 2, 3, 4, 5, 6 };

	Proto__ControlPlane__V1__HopField hop_field = PROTO__CONTROL_PLANE__V1__HOP_FIELD__INIT;
	hop_field.ingress = 1;
	hop_field.egress = 2;
	hop_field.exp_time = 63;
	hop_field.mac = { sizeof(mac), const_cast<std::uint8_t *>(mac) };

	Proto__ControlPlane__V1__HopEntry hop_entry = PROTO__CONTROL_PLANE__V1__HOP_ENTRY__INIT;
	hop_entry.hop_field = &hop_field;
	hop_entry.ingress_mtu = 1472;

	Proto__ControlPlane__V1__HopField peer_hop_field = PROTO__CONTROL_PLANE__V1__HOP_FIELD__INIT;
	peer_hop_field.ingress = 7;
	peer_hop_field.egress = 2;
	peer_hop_field.exp_time = 10;
	peer_hop_field.mac = { sizeof(mac), const_cast<std::uint8_t *>(mac) };
	Proto__ControlPlane__V1__PeerEntry peer_entry = PROTO__CONTROL_PLANE__V1__PEER_ENTRY__INIT;
	peer_entry.peer_isd_as = parse_ia("1-ff00:0:130");
	peer_entry.peer_interface = 9;
	peer_entry.peer_mtu = 1400;
	peer_entry.hop_field = &peer_hop_field;
	Proto__ControlPlane__V1__PeerEntry *peer_entries[] = { &peer_entry };

	// The static info extension
	Proto__ControlPlane__V1__LatencyInfo__IntraEntry intra_latency = PROTO__CONTROL_PLANE__V1__LATENCY_INFO__INTRA_ENTRY__INIT;
	intra_latency.key = 1;
	intra_latency.value = 1500;
	Proto__ControlPlane__V1__LatencyInfo__IntraEntry *intra_latencies[] = { &intra_latency };
	Proto__ControlPlane__V1__LatencyInfo__InterEntry inter_latency = PROTO__CONTROL_PLANE__V1__LATENCY_INFO__INTER_ENTRY__INIT;
	inter_latency.key = 2;
	inter_latency.value = 2500000;
	Proto__ControlPlane__V1__LatencyInfo__InterEntry *inter_latencies[] = { &inter_latency };
	Proto__ControlPlane__V1__LatencyInfo latency = PROTO__CONTROL_PLANE__V1__LATENCY_INFO__INIT;
	latency.n_intra = 1;
	latency.intra = intra_latencies;
	latency.n_inter = 1;
	latency.inter = inter_latencies;

	Proto__ControlPlane__V1__BandwidthInfo__IntraEntry intra_bandwidth = PROTO__CONTROL_PLANE__V1__BANDWIDTH_INFO__INTRA_ENTRY__INIT;
	intra_bandwidth.key = 1;
	intra_bandwidth.value = 10000;
	Proto__ControlPlane__V1__BandwidthInfo__IntraEntry *intra_bandwidths[] = { &intra_bandwidth };
	Proto__ControlPlane__V1__BandwidthInfo bandwidth = PROTO__CONTROL_PLANE__V1__BANDWIDTH_INFO__INIT;
	bandwidth.n_intra = 1;
	bandwidth.intra = intra_bandwidths;

	char address[] = "Zurich";
	Proto__ControlPlane__V1__GeoCoordinates geo_coordinates = PROTO__CONTROL_PLANE__V1__GEO_COORDINATES__INIT;
	geo_coordinates.latitude = 47.5f;
	geo_coordinates.longitude = 8.25f;
	geo_coordinates.address = address;
	Proto__ControlPlane__V1__StaticInfoExtension__GeoEntry geo = PROTO__CONTROL_PLANE__V1__STATIC_INFO_EXTENSION__GEO_ENTRY__INIT;
	geo.key = 1;
	geo.value = &geo_coordinates;
	Proto__ControlPlane__V1__StaticInfoExtension__GeoEntry *geos[] = { &geo };

	Proto__ControlPlane__V1__StaticInfoExtension__LinkTypeEntry link_type = PROTO__CONTROL_PLANE__V1__STATIC_INFO_EXTENSION__LINK_TYPE_ENTRY__INIT;
	link_type.key = 2;
	link_type.value = PROTO__CONTROL_PLANE__V1__LINK_TYPE__LINK_TYPE_MULTI_HOP;
	Proto__ControlPlane__V1__StaticInfoExtension__LinkTypeEntry *link_types[] = { &link_type };

	Proto__ControlPlane__V1__StaticInfoExtension__InternalHopsEntry internal_hops = PROTO__CONTROL_PLANE__V1__STATIC_INFO_EXTENSION__INTERNAL_HOPS_ENTRY__INIT;
	internal_hops.key = 1;
	internal_hops.value = 3;
	Proto__ControlPlane__V1__StaticInfoExtension__InternalHopsEntry *internal_hopses[] = { &internal_hops };

	char note[] = "a note";
	Proto__ControlPlane__V1__StaticInfoExtension static_info = PROTO__CONTROL_PLANE__V1__STATIC_INFO_EXTENSION__INIT;
	static_info.latency = &latency;
	static_info.bandwidth = &bandwidth;
	static_info.n_geo = 1;
	static_info.geo = geos;
	static_info.n_link_type = 1;
	static_info.link_type = link_types;
	static_info.n_internal_hops = 1;
	static_info.internal_hops = internal_hopses;
	static_info.note = note;
	Proto__ControlPlane__V1__PathSegmentExtensions extensions = PROTO__CONTROL_PLANE__V1__PATH_SEGMENT_EXTENSIONS__INIT;
	extensions.static_info = &static_info;

	Proto__ControlPlane__V1__ASEntrySignedBody body = PROTO__CONTROL_PLANE__V1__ASENTRY_SIGNED_BODY__INIT;
	body.isd_as = parse_ia("1-ff00:0:111");
	body.next_isd_as = parse_ia("1-ff00:0:112");
	body.hop_entry = &hop_entry;
	body.mtu = 1500;
	if (spec.full) {
		body.n_peer_entries = 1;
		body.peer_entries = peer_entries;
		body.extensions = &extensions;
	}
	const Bytes body_bytes = pack_message(&body.base);

	Proto__Crypto__V1__HeaderAndBodyInternal header_and_body = PROTO__CRYPTO__V1__HEADER_AND_BODY_INTERNAL__INIT;
	header_and_body.body = binary(body_bytes);
	const Bytes header_and_body_bytes = pack_message(&header_and_body.base);

	Proto__Crypto__V1__SignedMessage signed_message = PROTO__CRYPTO__V1__SIGNED_MESSAGE__INIT;
	signed_message.header_and_body = binary(header_and_body_bytes);
	Proto__ControlPlane__V1__ASEntry as_entry = PROTO__CONTROL_PLANE__V1__ASENTRY__INIT;
	as_entry.signed_ = &signed_message;
	Proto__ControlPlane__V1__ASEntry *as_entries[] = { &as_entry };

	Proto__ControlPlane__V1__SegmentInformation info = PROTO__CONTROL_PLANE__V1__SEGMENT_INFORMATION__INIT;
	info.timestamp = 1700000000;
	info.segment_id = 0x12345; // does not fit into 16 bits
	const Bytes info_bytes = pack_message(&info.base);

	Proto__ControlPlane__V1__PathSegment segment = PROTO__CONTROL_PLANE__V1__PATH_SEGMENT__INIT;
	segment.segment_info = binary(info_bytes);
	segment.n_as_entries = 1;
	segment.as_entries = as_entries;
	Proto__ControlPlane__V1__PathSegment *segments[] = { &segment };

	Proto__ControlPlane__V1__SegmentsResponse__Segments segment_list = PROTO__CONTROL_PLANE__V1__SEGMENTS_RESPONSE__SEGMENTS__INIT;
	segment_list.n_segments = 1;
	segment_list.segments = segments;
	Proto__ControlPlane__V1__SegmentsResponse__SegmentsEntry entry = PROTO__CONTROL_PLANE__V1__SEGMENTS_RESPONSE__SEGMENTS_ENTRY__INIT;
	entry.key = spec.type;
	entry.value = &segment_list;
	Proto__ControlPlane__V1__SegmentsResponse__SegmentsEntry *entries[] = { &entry };

	Proto__ControlPlane__V1__SegmentsResponse response = PROTO__CONTROL_PLANE__V1__SEGMENTS_RESPONSE__INIT;
	if (spec.with_segments) {
		response.n_segments = 1;
		response.segments = entries;
	}
	return pack_message(&response.base);
}

Bytes gzip(const Bytes &data)
{
	z_stream stream = {};
	REQUIRE(deflateInit2(&stream, Z_DEFAULT_COMPRESSION, Z_DEFLATED, 15 + 16, 8, Z_DEFAULT_STRATEGY) == Z_OK);
	Bytes out(deflateBound(&stream, static_cast<uLong>(data.size())) + 64);
	stream.next_in = const_cast<Bytef *>(data.data());
	stream.avail_in = static_cast<uInt>(data.size());
	stream.next_out = out.data();
	stream.avail_out = static_cast<uInt>(out.size());
	REQUIRE(deflate(&stream, Z_FINISH) == Z_STREAM_END);
	out.resize(stream.total_out);
	deflateEnd(&stream);
	return out;
}

void append_frame(Bytes &out, std::uint8_t type, std::uint8_t flags, std::uint32_t stream_id, const Bytes &payload)
{
	const std::uint32_t len = static_cast<std::uint32_t>(payload.size());
	out.push_back(static_cast<std::uint8_t>(len >> 16));
	out.push_back(static_cast<std::uint8_t>(len >> 8));
	out.push_back(static_cast<std::uint8_t>(len));
	out.push_back(type);
	out.push_back(flags);
	out.push_back(static_cast<std::uint8_t>(stream_id >> 24));
	out.push_back(static_cast<std::uint8_t>(stream_id >> 16));
	out.push_back(static_cast<std::uint8_t>(stream_id >> 8));
	out.push_back(static_cast<std::uint8_t>(stream_id));
	append(out, payload.data(), payload.size());
}

// A HPACK header field without indexing and without Huffman coding (names and values are shorter than 127 bytes).
void append_literal_header(Bytes &out, const std::string &name, const std::string &value)
{
	out.push_back(0x00);
	out.push_back(static_cast<std::uint8_t>(name.size()));
	append(out, reinterpret_cast<const std::uint8_t *>(name.data()), name.size());
	out.push_back(static_cast<std::uint8_t>(value.size()));
	append(out, reinterpret_cast<const std::uint8_t *>(value.data()), value.size());
}

// What the fake control service answers a call with.
struct Reply {
	// The message (with the gRPC prefix) of the DATA frame, empty for no DATA frame
	Bytes data;
	// The value of the grpc-status trailer, empty for no trailer
	std::string grpc_status = "0";
};

Bytes grpc_message(const Bytes &message, bool compressed)
{
	Bytes out;
	const Bytes payload = compressed ? gzip(message) : message;
	out.push_back(compressed ? 1 : 0);
	for (int shift = 24; shift >= 0; shift -= 8) {
		out.push_back(static_cast<std::uint8_t>(payload.size() >> shift));
	}
	append(out, payload.data(), payload.size());
	return out;
}

// The HTTP/2 frames that answer the first request stream.
Bytes build_reply(const Reply &reply)
{
	Bytes out;
	append_frame(out, 4, 0, 0, {}); // SETTINGS
	append_frame(out, 4, 1, 0, {}); // SETTINGS ACK

	Bytes headers;
	headers.push_back(0x88); // :status 200
	append_literal_header(headers, "content-type", "application/grpc");
	append_frame(out, 1, 0x4, 1, headers); // HEADERS, END_HEADERS

	bool end_stream_in_data = false;
	if (!reply.data.empty()) {
		end_stream_in_data = reply.grpc_status.empty();
		append_frame(out, 0, end_stream_in_data ? 0x1 : 0, 1, reply.data);
	}
	if (!reply.grpc_status.empty()) {
		Bytes trailers;
		append_literal_header(trailers, "grpc-status", reply.grpc_status);
		append_frame(out, 1, 0x5, 1, trailers); // HEADERS, END_HEADERS and END_STREAM
	} else if (!end_stream_in_data) {
		append_frame(out, 0, 0x1, 1, {});
	}
	return out;
}

bool read_all(int fd, std::uint8_t *buf, std::size_t len)
{
	while (len > 0) {
		ssize_t n = read(fd, buf, len);
		if (n <= 0) {
			return false;
		}
		buf += n;
		len -= static_cast<std::size_t>(n);
	}
	return true;
}

// The child process: accepts connections, reads the connection preface and frames up to the end of the first request
// stream (a DATA frame with END_STREAM), answers it with the reply and closes the connection.
[[noreturn]] void serve(int listen_fd, const Bytes &reply_bytes, int connections)
{
	for (int i = 0; i < connections; i++) {
		int fd = accept(listen_fd, nullptr, nullptr);
		if (fd < 0) {
			continue;
		}

		std::uint8_t preface[24];
		bool done = read_all(fd, preface, sizeof(preface));
		while (done) {
			std::uint8_t header[9];
			if (!read_all(fd, header, sizeof(header))) {
				break;
			}
			const std::size_t len = (static_cast<std::size_t>(header[0]) << 16) | (static_cast<std::size_t>(header[1]) << 8)
									| header[2];
			Bytes payload(len);
			if (!read_all(fd, payload.data(), len)) {
				break;
			}
			// A DATA frame (type 0) with END_STREAM (flag 1) ends the request
			if (header[3] == 0 && (header[4] & 0x1) != 0) {
				ssize_t ignored = write(fd, reply_bytes.data(), reply_bytes.size());
				(void)ignored;
				// Give the client time to read the reply
				usleep(200000);
				break;
			}
		}
		close(fd);
	}
	_exit(0);
}

// A fake control service that answers every connection with the same reply.
struct FakeControlService {
	int listen_fd;
	sockaddr_in addr;
	pid_t pid;

	explicit FakeControlService(const Reply &reply, int connections = 1)
	{
		listen_fd = listen_on_loopback(&addr);
		const Bytes reply_bytes = build_reply(reply);
		pid = fork();
		REQUIRE(pid >= 0);
		if (pid == 0) {
			serve(listen_fd, reply_bytes, connections);
		}
	}

	~FakeControlService()
	{
		close(listen_fd);
		waitpid(pid, nullptr, 0);
	}

	scion::Topology topology() const
	{
		return control_service_topology(addr);
	}
};

const scion_ia kSrc = 0x0001ff0000000111ULL;
const scion_ia kDst = 0x0001ff0000000112ULL;

} // namespace

TEST_CASE("control_service: lookup_returns_the_segments")
{
	Reply reply;
	reply.data = grpc_message(build_segments_response({ .type = 1, .full = true }), false);
	FakeControlService service(reply);
	scion::Topology topology = service.topology();

	auto list = lookup_unverified(topology, kSrc, kDst);
	REQUIRE(list.has_value());
	CHECK(list->type == scion::SegmentType::Up);
	REQUIRE(list->segments.size() == 1);

	const scion::PathSegment &segment = list->segments[0];
	CHECK(segment.info.timestamp == 1700000000);
	// The segment ID is cast down to 16 bits
	CHECK(segment.info.segment_id == 0x2345);
	REQUIRE(segment.as_entries.size() == 1);

	const scion::AsEntry &entry = segment.as_entries[0];
	CHECK(entry.local == parse_ia("1-ff00:0:111"));
	CHECK(entry.next == parse_ia("1-ff00:0:112"));
	CHECK(entry.mtu == 1500);
	CHECK(entry.hop_entry.ingress_mtu == 1472);
	CHECK(entry.hop_entry.hop_field.cons_ingress == 1);
	CHECK(entry.hop_entry.hop_field.cons_egress == 2);
	CHECK(entry.hop_entry.hop_field.exp_time == 63);
	const std::uint8_t mac[6] = { 1, 2, 3, 4, 5, 6 };
	CHECK(std::memcmp(entry.hop_entry.hop_field.mac.data(), mac, sizeof(mac)) == 0);

	REQUIRE(entry.peer_entries.size() == 1);
	CHECK(entry.peer_entries[0].peer == parse_ia("1-ff00:0:130"));
	CHECK(entry.peer_entries[0].peer_interface == 9);
	CHECK(entry.peer_entries[0].peer_mtu == 1400);
	CHECK(entry.peer_entries[0].hop_field.cons_ingress == 7);
	CHECK(entry.peer_entries[0].hop_field.exp_time == 10);

	// The static info extension: latencies in microseconds are split into seconds and microseconds
	const scion::StaticInfoExtension &info = entry.extensions.static_info;
	REQUIRE(info.latency.intra.count(1) == 1);
	CHECK(info.latency.intra.at(1).tv_sec == 0);
	CHECK(info.latency.intra.at(1).tv_usec == 1500);
	REQUIRE(info.latency.inter.count(2) == 1);
	CHECK(info.latency.inter.at(2).tv_sec == 2);
	CHECK(info.latency.inter.at(2).tv_usec == 500000);
	REQUIRE(info.bandwidth.intra.count(1) == 1);
	CHECK(info.bandwidth.intra.at(1) == 10000);
	CHECK(info.bandwidth.inter.empty());
	REQUIRE(info.geo.count(1) == 1);
	CHECK(info.geo.at(1).latitude == doctest::Approx(47.5f));
	CHECK(info.geo.at(1).longitude == doctest::Approx(8.25f));
	REQUIRE(info.geo.at(1).address.has_value());
	CHECK(*info.geo.at(1).address == "Zurich");
	REQUIRE(info.link_type.count(2) == 1);
	CHECK(info.link_type.at(2) == SCION_LINK_TYPE_MULTI_HOP);
	REQUIRE(info.internal_hops.count(1) == 1);
	CHECK(info.internal_hops.at(1) == 3);
	REQUIRE(info.note.has_value());
	CHECK(*info.note == "a note");
}

TEST_CASE("control_service: lookup_without_extensions")
{
	Reply reply;
	reply.data = grpc_message(build_segments_response({ .type = 3, .full = false }), false);
	FakeControlService service(reply);
	scion::Topology topology = service.topology();

	auto list = lookup_unverified(topology, kSrc, kDst);
	REQUIRE(list.has_value());
	CHECK(list->type == scion::SegmentType::Core);
	REQUIRE(list->segments.size() == 1);
	REQUIRE(list->segments[0].as_entries.size() == 1);

	const scion::AsEntry &entry = list->segments[0].as_entries[0];
	CHECK(entry.peer_entries.empty());
	const scion::StaticInfoExtension &info = entry.extensions.static_info;
	CHECK(info.latency.intra.empty());
	CHECK(info.latency.inter.empty());
	CHECK(info.bandwidth.intra.empty());
	CHECK(info.geo.empty());
	CHECK(info.link_type.empty());
	CHECK(info.internal_hops.empty());
	CHECK_FALSE(info.note.has_value());
}

TEST_CASE("control_service: lookup_decompresses_gzip_responses")
{
	Reply reply;
	reply.data = grpc_message(build_segments_response({ .type = 2, .full = true }), true);
	FakeControlService service(reply);
	scion::Topology topology = service.topology();

	auto list = lookup_unverified(topology, kSrc, kDst);
	REQUIRE(list.has_value());
	CHECK(list->type == scion::SegmentType::Down);
	REQUIRE(list->segments.size() == 1);
	CHECK(list->segments[0].info.segment_id == 0x2345);
}

TEST_CASE("control_service: lookup_without_segments_is_empty")
{
	Reply reply;
	reply.data = grpc_message(build_segments_response({ .with_segments = false }), false);
	FakeControlService service(reply);
	scion::Topology topology = service.topology();

	auto list = lookup_unverified(topology, kSrc, kDst);
	REQUIRE(list.has_value());
	CHECK(list->type == scion::SegmentType::Unspecified);
	CHECK(list->segments.empty());
}

TEST_CASE("control_service: lookup_grpc_error_status")
{
	Reply reply;
	reply.grpc_status = "2";
	FakeControlService service(reply);
	scion::Topology topology = service.topology();

	auto list = lookup_unverified(topology, kSrc, kDst);
	REQUIRE(!list.has_value());
	CHECK(list.error() == SCION_ERR_CONTROL_SERVICE_ERROR);
}

TEST_CASE("control_service: lookup_without_grpc_status_fails")
{
	Reply reply;
	reply.data = grpc_message(build_segments_response({}), false);
	reply.grpc_status = "";
	FakeControlService service(reply);
	scion::Topology topology = service.topology();

	auto list = lookup_unverified(topology, kSrc, kDst);
	REQUIRE(!list.has_value());
	CHECK(list.error() == SCION_ERR_CONTROL_SERVICE_REQUEST_FAIL);
}

TEST_CASE("control_service: lookup_invalid_message")
{
	// A truncated protobuf message
	Reply reply;
	reply.data = grpc_message(Bytes{ 0x0a, 0x10, 0x01 }, false);
	FakeControlService service(reply);
	scion::Topology topology = service.topology();

	auto list = lookup_unverified(topology, kSrc, kDst);
	REQUIRE(!list.has_value());
	CHECK(list.error() == SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID);
}

TEST_CASE("control_service: lookup_compressed_flag_without_gzip_data")
{
	// The compression flag is set, but the message does not start with the gzip magic bytes
	Reply reply;
	reply.data = { 0x01, 0, 0, 0, 3, 0x0a, 0x00, 0x00 };
	FakeControlService service(reply);
	scion::Topology topology = service.topology();

	auto list = lookup_unverified(topology, kSrc, kDst);
	REQUIRE(!list.has_value());
	CHECK(list.error() == SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID);
}

TEST_CASE("control_service: lookup_corrupt_gzip_data")
{
	Reply reply;
	reply.data = { 0x01, 0, 0, 0, 12, 0x1f, 0x8b, 0x08, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
	FakeControlService service(reply);
	scion::Topology topology = service.topology();

	auto list = lookup_unverified(topology, kSrc, kDst);
	REQUIRE(!list.has_value());
	CHECK(list.error() == SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID);
}

TEST_CASE("control_service: dst_core_check_same_isd")
{
	// A core segment: the destination is a core AS
	{
		Reply reply;
		reply.data = grpc_message(build_segments_response({ .type = 3 }), false);
		FakeControlService service(reply);
		scion::Topology topology = service.topology();
		auto core = scion::dst_core_check(topology, kSrc, kDst);
		REQUIRE(core.has_value());
		CHECK(*core);
	}
	// A segment of another type: it is not
	{
		Reply reply;
		reply.data = grpc_message(build_segments_response({ .type = 2 }), false);
		FakeControlService service(reply);
		scion::Topology topology = service.topology();
		auto core = scion::dst_core_check(topology, kSrc, kDst);
		REQUIRE(core.has_value());
		CHECK_FALSE(*core);
	}
	// No segments at all: it is
	{
		Reply reply;
		reply.data = grpc_message(build_segments_response({ .with_segments = false }), false);
		FakeControlService service(reply);
		scion::Topology topology = service.topology();
		auto core = scion::dst_core_check(topology, kSrc, kDst);
		REQUIRE(core.has_value());
		CHECK(*core);
	}
	// An error of the control service
	{
		Reply reply;
		reply.grpc_status = "13";
		FakeControlService service(reply);
		scion::Topology topology = service.topology();
		auto core = scion::dst_core_check(topology, kSrc, kDst);
		REQUIRE(!core.has_value());
		CHECK(core.error() == SCION_ERR_CONTROL_SERVICE_ERROR);
	}
}

TEST_CASE("control_service: dst_core_check_different_isds")
{
	const scion_ia dst = parse_ia("2-ff00:0:220");

	// The lookup succeeds: the destination is a core AS
	{
		Reply reply;
		reply.data = grpc_message(build_segments_response({ .type = 3 }), false);
		FakeControlService service(reply);
		scion::Topology topology = service.topology();
		auto core = scion::dst_core_check(topology, kSrc, dst);
		REQUIRE(core.has_value());
		CHECK(*core);
	}
	// The control service answers with the status code 2 (unknown): it is not
	{
		Reply reply;
		reply.grpc_status = "2";
		FakeControlService service(reply);
		scion::Topology topology = service.topology();
		auto core = scion::dst_core_check(topology, kSrc, dst);
		REQUIRE(core.has_value());
		CHECK_FALSE(*core);
	}
	// Another error
	{
		Reply reply;
		reply.grpc_status = "14";
		FakeControlService service(reply);
		scion::Topology topology = service.topology();
		auto core = scion::dst_core_check(topology, kSrc, dst);
		REQUIRE(!core.has_value());
		CHECK(core.error() == SCION_ERR_CONTROL_SERVICE_ERROR);
	}
}
