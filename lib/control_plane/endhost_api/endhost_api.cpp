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

// The requests of a network to the endhost API (control_plane/endhost_api/endhost_api.c of csnet), unary ConnectRPC
// calls over HTTP/1.1, see control_plane/control_plane.hpp.

#include <cstddef>
#include <cstdint>
#include <ctime>
#include <span>
#include <utility>
#include <vector>

#include "control_plane/control_plane.hpp"
#include "control_plane/endhost_api/connectrpc.hpp"
#include "control_plane/network.hpp"
#include "control_plane/network_trcs.hpp"
#include "proto/endhost/v1/path.pb-c.h"
#include "proto/endhost/v1/trust.pb-c.h"
#include "util/protobuf.hpp"

namespace scion {

namespace {

constexpr const char kListSegmentsProcedure[] = "/scion.endhost.v1.SegmentsService/ListSegments";
constexpr const char kListChainsProcedure[] = "/scion.endhost.v1.TrustService/ListChains";
constexpr const char kGetTrcProcedure[] = "/scion.endhost.v1.TrustService/GetTrc";

using ListSegmentsResponse = Message<Scion__Endhost__V1__ListSegmentsResponse,
	scion__endhost__v1__list_segments_response__free_unpacked>;
using ListChainsResponse = Message<Scion__Endhost__V1__ListChainsResponse,
	scion__endhost__v1__list_chains_response__free_unpacked>;
using GetTrcResponse = Message<Scion__Endhost__V1__GetTrcResponse, scion__endhost__v1__get_trc_response__free_unpacked>;

// Packs a request message and calls a procedure of the endhost API of a network with it
Result<std::vector<std::uint8_t>> eh_call(const Network &net, const char *procedure, const ProtobufCMessage *request)
{
	const std::size_t request_len = protobuf_c_message_get_packed_size(request);
	// An empty request has no bytes
	std::vector<std::uint8_t> request_buf(request_len + 1);
	(void)protobuf_c_message_pack(request, request_buf.data());

	return connectrpc::call(net.topology->endhost_api, procedure, { request_buf.data(), request_len });
}

// Converts the segments of one type of a response into a list
Result<PathSegmentList> eh_segments_from_protobuf(
	const Network &net, Proto__ControlPlane__V1__PathSegment **pb_segments, std::size_t n_segments, SegmentType type)
{
	PathSegmentList segments;
	if (n_segments > 0) {
		auto converted = path_segments_from_protobuf(net, { pb_segments, n_segments });
		if (!converted) {
			return fail(converted.error());
		}
		segments = std::move(*converted);
	}
	segments.type = type;
	return segments;
}

Result<FetchedSegments> eh_fetch_segments(const Network &net, scion_ia src, scion_ia dst)
{
	// Each page has the segments of complete paths, the first page those of the most desirable ones
	Scion__Endhost__V1__ListSegmentsRequest request = SCION__ENDHOST__V1__LIST_SEGMENTS_REQUEST__INIT;
	request.src_isd_as = src;
	request.dst_isd_as = dst;

	auto response_buf = eh_call(net, kListSegmentsProcedure, &request.base);
	if (!response_buf) {
		return fail(response_buf.error());
	}

	ListSegmentsResponse response(
		scion__endhost__v1__list_segments_response__unpack(nullptr, response_buf->size(), response_buf->data()));
	if (response == nullptr) {
		return fail(SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID);
	}

	FetchedSegments fetched;
	auto ups = eh_segments_from_protobuf(net, response->up_segments, response->n_up_segments, SegmentType::Up);
	if (!ups) {
		return fail(ups.error());
	}
	fetched.ups = std::move(*ups);
	auto cores = eh_segments_from_protobuf(
		net, response->core_segments, response->n_core_segments, SegmentType::Core);
	if (!cores) {
		return fail(cores.error());
	}
	fetched.cores = std::move(*cores);
	auto downs = eh_segments_from_protobuf(
		net, response->down_segments, response->n_down_segments, SegmentType::Down);
	if (!downs) {
		return fail(downs.error());
	}
	fetched.downs = std::move(*downs);
	return fetched;
}

Result<pki::CertChain> eh_fetch_chain(
	const Network &net, scion_ia ia, std::span<const std::uint8_t> subject_key_id, std::time_t now)
{
	Scion__Endhost__V1__Subject subject = SCION__ENDHOST__V1__SUBJECT__INIT;
	subject.isd_as = ia;
	subject.subject_key_id.data = const_cast<std::uint8_t *>(subject_key_id.data());
	subject.subject_key_id.len = subject_key_id.size();
	Scion__Endhost__V1__Subject *subjects[] = { &subject };

	// The chains that are valid now
	Scion__Endhost__V1__ListChainsRequest request = SCION__ENDHOST__V1__LIST_CHAINS_REQUEST__INIT;
	request.n_subjects = 1;
	request.subjects = subjects;
	request.at_least_valid_since = static_cast<std::uint32_t>(now);
	request.at_least_valid_until = static_cast<std::uint32_t>(now);

	auto response_buf = eh_call(net, kListChainsProcedure, &request.base);
	if (!response_buf) {
		return fail(response_buf.error());
	}

	ListChainsResponse response(
		scion__endhost__v1__list_chains_response__unpack(nullptr, response_buf->size(), response_buf->data()));
	if (response == nullptr) {
		return fail(SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID);
	}

	// The error of the last chain that did not verify
	Error err = SCION_ERR_CERT_CHAIN_UNVERIFIED;
	for (std::size_t i = 0; i < response->n_chains; i++) {
		const Scion__Endhost__V1__Chain *pb_chain = response->chains[i];
		auto chain = pki::cert_chain_parse(
			{ pb_chain->as_cert.data, pb_chain->as_cert.len }, { pb_chain->ca_cert.data, pb_chain->ca_cert.len });
		if (!chain) {
			if (chain.error() == SCION_ERR_MEM_ALLOC_FAIL) {
				return chain;
			}
			err = SCION_ERR_CERT_CHAIN_UNVERIFIED;
			continue;
		}

		err = network_verify_requested_chain(net, *chain, ia, subject_key_id, now);
		if (err == kOk) {
			return chain;
		}
		if (err == SCION_ERR_MEM_ALLOC_FAIL) {
			break;
		}
	}
	return fail(err);
}

Result<pki::Trc> eh_fetch_trc(const Network &net, Isd isd, std::uint64_t base, std::uint64_t serial)
{
	Scion__Endhost__V1__GetTrcRequest request = SCION__ENDHOST__V1__GET_TRC_REQUEST__INIT;
	request.isd = isd;
	request.base_ = base;
	request.serial = serial;

	auto response_buf = eh_call(net, kGetTrcProcedure, &request.base);
	if (!response_buf) {
		return fail(response_buf.error());
	}

	GetTrcResponse response(
		scion__endhost__v1__get_trc_response__unpack(nullptr, response_buf->size(), response_buf->data()));
	if (response == nullptr) {
		return fail(SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID);
	}

	// The endhost API answers with an empty response if it does not have the TRC
	if (response->trc.len == 0) {
		return fail(SCION_ERR_TRC_INVALID);
	}
	return pki::trc_parse({ response->trc.data, response->trc.len });
}

} // namespace

const ControlPlane kEndhostApi = {
	.fetch_segments = eh_fetch_segments,
	.fetch_chain = eh_fetch_chain,
	.fetch_trc = eh_fetch_trc,
};

} // namespace scion
