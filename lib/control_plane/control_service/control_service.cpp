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

#include "control_plane/control_service/control_service.hpp"

#include <cstddef>
#include <cstdint>
#include <span>
#include <sys/socket.h>
#include <utility>
#include <vector>

#include "common/isd_as.hpp"
#include "control_plane/control_plane.hpp"
#include "control_plane/control_service/http2_rpc.hpp"
#include "control_plane/network_trcs.hpp"
#include "proto/control_plane/v1/cppki.pb-c.h"
#include "proto/control_plane/v1/seg.pb-c.h"
#include "util/protobuf.hpp"

namespace scion {

namespace {

constexpr const char kSegmentsPath[] = "/proto.control_plane.v1.SegmentLookupService/Segments";
constexpr const char kChainsPath[] = "/proto.control_plane.v1.TrustMaterialService/Chains";
constexpr const char kTrcPath[] = "/proto.control_plane.v1.TrustMaterialService/TRC";

using CsSegmentsResponse = Message<Proto__ControlPlane__V1__SegmentsResponse,
	proto__control_plane__v1__segments_response__free_unpacked>;
using CsChainsResponse = Message<Proto__ControlPlane__V1__ChainsResponse,
	proto__control_plane__v1__chains_response__free_unpacked>;
using CsTrcResponse
	= Message<Proto__ControlPlane__V1__TRCResponse, proto__control_plane__v1__trcresponse__free_unpacked>;

SplitSegments make_split(bool has_up, scion_ia up_src, scion_ia up_dst, bool has_core, scion_ia core_src,
	scion_ia core_dst, bool has_down, scion_ia down_src, scion_ia down_dst)
{
	SplitSegments split;
	split.has_up = has_up;
	split.up_src = up_src;
	split.up_dst = up_dst;
	split.has_core = has_core;
	split.core_src = core_src;
	split.core_dst = core_dst;
	split.has_down = has_down;
	split.down_src = down_src;
	split.down_dst = down_dst;
	return split;
}

// Makes a unary gRPC call to the control service of a topology
Result<rpc::Response> cs_request(const Topology &topology, const char *path, std::span<const std::uint8_t> request)
{
	return rpc::request(reinterpret_cast<const sockaddr *>(&topology.cs_addr), topology.cs_addr_len, path, request);
}

// Makes a call whose response must have the gRPC status 0
Result<rpc::Response> cs_call(const Topology &topology, const char *path, std::span<const std::uint8_t> request)
{
	auto response = cs_request(topology, path, request);
	if (!response) {
		return response;
	}

	if (response->grpc_status != 0) {
		return fail(rpc::grpc_status_to_error(response->grpc_status));
	}

	return response;
}

// Makes the segment lookup call for a pair of ASes.
Result<rpc::Response> segments_request(const Topology &topology, scion_ia src, scion_ia dst)
{
	Proto__ControlPlane__V1__SegmentsRequest seg_req = PROTO__CONTROL_PLANE__V1__SEGMENTS_REQUEST__INIT;
	seg_req.src_isd_as = src;
	seg_req.dst_isd_as = dst;

	std::vector<std::uint8_t> msg_buf(proto__control_plane__v1__segments_request__get_packed_size(&seg_req));
	(void)proto__control_plane__v1__segments_request__pack(&seg_req, msg_buf.data());

	return cs_request(topology, kSegmentsPath, msg_buf);
}

// Returns the first chain of a response that is the requested one and that the network verifies
Result<pki::CertChain> find_verified_chain(const Network &net, const Proto__ControlPlane__V1__ChainsResponse &response,
	scion_ia ia, std::span<const std::uint8_t> subject_key_id, std::time_t now)
{
	for (std::size_t i = 0; i < response.n_chains; i++) {
		const Proto__ControlPlane__V1__Chain *pb_chain = response.chains[i];
		auto chain = pki::cert_chain_parse(
			{ pb_chain->as_cert.data, pb_chain->as_cert.len }, { pb_chain->ca_cert.data, pb_chain->ca_cert.len });
		if (!chain) {
			if (chain.error() == SCION_ERR_MEM_ALLOC_FAIL) {
				return chain;
			}
			continue;
		}

		const Error err = network_verify_requested_chain(net, *chain, ia, subject_key_id, now);
		if (err == kOk) {
			return chain;
		}
		if (err == SCION_ERR_MEM_ALLOC_FAIL) {
			return fail(err);
		}
	}

	return fail(SCION_ERR_CERT_CHAIN_UNVERIFIED);
}

} // namespace

Result<SplitSegments> split_segments(scion_ia src, bool src_is_core, scion_ia dst, bool dst_is_core)
{
	if (src == dst) {
		// Case (1)
		return make_split(false, 0, 0, false, 0, 0, false, 0, 0);
	}

	if (src_is_core && dst_is_core) {
		// Case (2)
		return make_split(false, 0, 0, true, src, dst, false, 0, 0);
	}

	if (ia_get_isd(src) == ia_get_isd(dst)) {
		const scion_ia wildcard = ia_to_wildcard(src);
		if (src_is_core) {
			// Case (3), Optimizations not yet handled
			return make_split(false, 0, 0, true, src, wildcard, true, wildcard, dst);
		}
		if (dst_is_core) {
			// Case (4), Optimizations not yet handled
			return make_split(true, src, wildcard, true, wildcard, dst, false, 0, 0);
		}
		// Case (5), Optimizations not yet handled
		return make_split(true, src, wildcard, true, wildcard, wildcard, true, wildcard, dst);
	}

	if (src_is_core) {
		// Case (6)
		const scion_ia dst_wildcard = ia_to_wildcard(dst);
		return make_split(false, 0, 0, true, src, dst_wildcard, true, dst_wildcard, dst);
	}
	if (dst_is_core) {
		// Case (7)
		const scion_ia src_wildcard = ia_to_wildcard(src);
		return make_split(true, src, src_wildcard, true, src_wildcard, dst, false, 0, 0);
	}
	// Case (8)
	const scion_ia src_wildcard = ia_to_wildcard(src);
	const scion_ia dst_wildcard = ia_to_wildcard(dst);
	return make_split(true, src, src_wildcard, true, src_wildcard, dst_wildcard, true, dst_wildcard, dst);
}

Result<PathSegmentList> path_segments_lookup(const Network &network, scion_ia src, scion_ia dst)
{
	auto response = segments_request(*network.topology, src, dst);
	if (!response) {
		return fail(response.error());
	}

	if (response->grpc_status != 0) {
		return fail(rpc::grpc_status_to_error(response->grpc_status));
	}

	CsSegmentsResponse pb_response(proto__control_plane__v1__segments_response__unpack(
		nullptr, response->message.size(), response->message.data()));
	if (!pb_response) {
		return fail(SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID);
	}

	// The response has the segments of one type
	if (pb_response->n_segments == 0) {
		return PathSegmentList{};
	}
	const Proto__ControlPlane__V1__SegmentsResponse__SegmentsEntry *entry = pb_response->segments[0];
	if (entry == nullptr || entry->value == nullptr
		|| (entry->value->n_segments > 0 && entry->value->segments == nullptr)) {
		return fail(SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID);
	}
	auto segments = path_segments_from_protobuf(network, { entry->value->segments, entry->value->n_segments });
	if (segments) {
		segments->type = static_cast<SegmentType>(entry->key);
	}
	return segments;
}

// By making a segment lookup, we can figure out if the destination AS is a core AS or not.
// We have the following cases:
// (1): src and dst are in different ISDs:
//      --> if a direct lookup wildcard(src)->dst succeeds, then dst is a core, else it's not.
// (2): src and dst are in same ISD:
//      --> a direct lookup wildcard(src)->dst should always succeed. We check the key of the first segment entry:
//          if key == 3 --> core segment -> dst is core,
//          if key != 3 --> non-core segment -> dst is non-core,
//          if there is none --> from our AS no core segments with destination dst make sense (i.e. they don't
//          exist), but as it succeeds, dst is core.
Result<bool> dst_core_check(const Topology &topology, scion_ia src, scion_ia dst)
{
	const bool single_isd = ia_get_isd(src) == ia_get_isd(dst);

	auto response = segments_request(topology, ia_to_wildcard(src), dst);
	if (!response) {
		return fail(response.error());
	}

	if (single_isd) {
		if (response->grpc_status != 0) {
			return fail(rpc::grpc_status_to_error(response->grpc_status));
		}

		CsSegmentsResponse pb_response(proto__control_plane__v1__segments_response__unpack(
			nullptr, response->message.size(), response->message.data()));
		if (!pb_response) {
			return fail(SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID);
		}
		if (pb_response->n_segments > 0) {
			// segment type 3 == Core segment
			return pb_response->segments[0]->key == 3;
		}
		// TODO: check this again
		// If it succeeds, i.e. status code 0, but has no segments, it has to be core. A non-core AS always needs at
		// least one segment, otherwise it is disconnected, which can't be.
		return true;
	}

	if (response->grpc_status == 0) {
		return true;
	}
	if (response->grpc_status == 2) {
		return false;
	}
	return fail(rpc::grpc_status_to_error(response->grpc_status));
}

namespace {

Result<FetchedSegments> cs_fetch_segments(const Network &net, scion_ia src, scion_ia dst)
{
	const Topology &topology = *net.topology;
	const bool src_is_core = topology_is_local_as_core(topology);
	const Result<bool> dst_is_core = dst_core_check(topology, src, dst);
	if (!dst_is_core) {
		return fail(dst_is_core.error());
	}

	const Result<SplitSegments> split_requests = split_segments(src, src_is_core, dst, *dst_is_core);
	if (!split_requests) {
		return fail(split_requests.error());
	}

	// A segment type that is not needed gives an empty list.
	FetchedSegments fetched;
	if (split_requests->has_up) {
		auto lookup = path_segments_lookup(net, split_requests->up_src, split_requests->up_dst);
		if (!lookup) {
			return fail(lookup.error());
		}
		fetched.ups = std::move(*lookup);
	}
	if (split_requests->has_core) {
		auto lookup = path_segments_lookup(net, split_requests->core_src, split_requests->core_dst);
		if (!lookup) {
			return fail(lookup.error());
		}
		fetched.cores = std::move(*lookup);
	}
	if (split_requests->has_down) {
		auto lookup = path_segments_lookup(net, split_requests->down_src, split_requests->down_dst);
		if (!lookup) {
			return fail(lookup.error());
		}
		fetched.downs = std::move(*lookup);
	}
	return fetched;
}

Result<pki::CertChain> cs_fetch_chain(
	const Network &net, scion_ia ia, std::span<const std::uint8_t> subject_key_id, std::time_t now)
{
	Google__Protobuf__Timestamp date = GOOGLE__PROTOBUF__TIMESTAMP__INIT;
	date.seconds = static_cast<std::int64_t>(now);
	Proto__ControlPlane__V1__ChainsRequest request = PROTO__CONTROL_PLANE__V1__CHAINS_REQUEST__INIT;
	request.isd_as = ia;
	request.subject_key_id.data = const_cast<std::uint8_t *>(subject_key_id.data());
	request.subject_key_id.len = subject_key_id.size();
	request.date = &date;

	std::vector<std::uint8_t> request_buf(proto__control_plane__v1__chains_request__get_packed_size(&request));
	(void)proto__control_plane__v1__chains_request__pack(&request, request_buf.data());

	auto response = cs_call(*net.topology, kChainsPath, request_buf);
	if (!response) {
		return fail(response.error());
	}

	CsChainsResponse pb_response(proto__control_plane__v1__chains_response__unpack(
		nullptr, response->message.size(), response->message.data()));
	if (pb_response == nullptr) {
		return fail(SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID);
	}

	return find_verified_chain(net, *pb_response, ia, subject_key_id, now);
}

Result<pki::Trc> cs_fetch_trc(const Network &net, Isd isd, std::uint64_t base, std::uint64_t serial)
{
	Proto__ControlPlane__V1__TRCRequest request = PROTO__CONTROL_PLANE__V1__TRCREQUEST__INIT;
	request.isd = isd;
	request.base_number = base;
	request.serial = serial;

	std::vector<std::uint8_t> request_buf(proto__control_plane__v1__trcrequest__get_packed_size(&request));
	(void)proto__control_plane__v1__trcrequest__pack(&request, request_buf.data());

	auto response = cs_call(*net.topology, kTrcPath, request_buf);
	if (!response) {
		return fail(response.error());
	}

	CsTrcResponse pb_response(
		proto__control_plane__v1__trcresponse__unpack(nullptr, response->message.size(), response->message.data()));
	if (pb_response == nullptr) {
		return fail(SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID);
	}

	// The control service answers with an empty TRC if it does not have the TRC
	if (pb_response->trc.len == 0) {
		return fail(SCION_ERR_TRC_INVALID);
	}
	return pki::trc_parse({ pb_response->trc.data, pb_response->trc.len });
}

} // namespace

const ControlPlane kControlService = {
	.fetch_segments = cs_fetch_segments,
	.fetch_chain = cs_fetch_chain,
	.fetch_trc = cs_fetch_trc,
};

} // namespace scion
