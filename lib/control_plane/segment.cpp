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

#include "control_plane/segment.hpp"

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <memory>
#include <string>
#include <sys/socket.h>
#include <sys/uio.h>
#include <ctime>
#include <cstdio>
#include <vector>

#include "common/isd_as.hpp"
#include "control_plane/network_trcs.hpp"
#include "control_plane/pki/cert_chain.hpp"
#include "proto/control_plane/v1/cppki.pb-c.h"
#include "proto/control_plane/v1/seg.pb-c.h"
#include "util/http2_rpc.hpp"
#include "util/protobuf.hpp"

namespace scion {

namespace {

constexpr const char kSegmentsPath[] = "/proto.control_plane.v1.SegmentLookupService/Segments";

using SegmentsResponse = Message<Proto__ControlPlane__V1__SegmentsResponse,
	proto__control_plane__v1__segments_response__free_unpacked>;
using SegmentInformation = Message<Proto__ControlPlane__V1__SegmentInformation,
	proto__control_plane__v1__segment_information__free_unpacked>;
using HeaderAndBody = Message<Proto__Crypto__V1__HeaderAndBodyInternal,
	proto__crypto__v1__header_and_body_internal__free_unpacked>;
using AsEntrySignedBody = Message<Proto__ControlPlane__V1__ASEntrySignedBody,
	proto__control_plane__v1__asentry_signed_body__free_unpacked>;
using Header = Message<Proto__Crypto__V1__Header, proto__crypto__v1__header__free_unpacked>;
using VerificationKeyId = Message<Proto__ControlPlane__V1__VerificationKeyID,
	proto__control_plane__v1__verification_key_id__free_unpacked>;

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

HopField hop_field_from_proto(const Proto__ControlPlane__V1__HopField &pb)
{
	HopField hop_field;
	hop_field.exp_time = static_cast<std::uint8_t>(pb.exp_time);
	hop_field.cons_ingress = static_cast<std::uint16_t>(pb.ingress);
	hop_field.cons_egress = static_cast<std::uint16_t>(pb.egress);
	std::memcpy(hop_field.mac.data(), pb.mac.data, std::min(pb.mac.len, hop_field.mac.size()));
	return hop_field;
}

timeval latency_from_microseconds(std::uint64_t microseconds)
{
	return { static_cast<time_t>(microseconds / 1000000), static_cast<suseconds_t>(microseconds % 1000000) };
}

// Converts the static info extension of an AS entry, an absent part stays empty.
void static_info_from_proto(const Proto__ControlPlane__V1__StaticInfoExtension &pb, StaticInfoExtension &info)
{
	if (pb.latency != nullptr) {
		for (size_t k = 0; k < pb.latency->n_intra; k++) {
			info.latency.intra[pb.latency->intra[k]->key] = latency_from_microseconds(pb.latency->intra[k]->value);
		}
		for (size_t k = 0; k < pb.latency->n_inter; k++) {
			info.latency.inter[pb.latency->inter[k]->key] = latency_from_microseconds(pb.latency->inter[k]->value);
		}
	}

	if (pb.bandwidth != nullptr) {
		for (size_t k = 0; k < pb.bandwidth->n_intra; k++) {
			info.bandwidth.intra[pb.bandwidth->intra[k]->key] = pb.bandwidth->intra[k]->value;
		}
		for (size_t k = 0; k < pb.bandwidth->n_inter; k++) {
			info.bandwidth.inter[pb.bandwidth->inter[k]->key] = pb.bandwidth->inter[k]->value;
		}
	}

	for (size_t k = 0; k < pb.n_geo; k++) {
		GeoCoordinates geo;
		const Proto__ControlPlane__V1__GeoCoordinates *value = pb.geo[k]->value;
		if (value != nullptr) {
			geo.latitude = value->latitude;
			geo.longitude = value->longitude;
			if (value->address != nullptr) {
				geo.address = std::string(value->address);
			}
		}
		info.geo[pb.geo[k]->key] = std::move(geo);
	}

	for (size_t k = 0; k < pb.n_link_type; k++) {
		info.link_type[pb.link_type[k]->key] = static_cast<scion_link_type>(pb.link_type[k]->value);
	}

	for (size_t k = 0; k < pb.n_internal_hops; k++) {
		info.internal_hops[pb.internal_hops[k]->key] = pb.internal_hops[k]->value;
	}

	if (pb.note != nullptr) {
		info.note = std::string(pb.note);
	}
}

// Converts one AS entry of a path segment. SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID if the entry is malformed.
Result<AsEntry> as_entry_from_proto(const Proto__ControlPlane__V1__ASEntry &pb)
{
	if (pb.signed_ == nullptr) {
		return fail(SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID);
	}

	const ProtobufCBinaryData raw_signed_header_body = pb.signed_->header_and_body;
	HeaderAndBody hb(proto__crypto__v1__header_and_body_internal__unpack(
		nullptr, raw_signed_header_body.len, raw_signed_header_body.data));
	if (!hb) {
		return fail(SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID);
	}
	AsEntrySignedBody body(proto__control_plane__v1__asentry_signed_body__unpack(nullptr, hb->body.len, hb->body.data));
	if (!body || body->hop_entry == nullptr || body->hop_entry->hop_field == nullptr) {
		return fail(SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID);
	}

	AsEntry as_entry;
	as_entry.local = body->isd_as;
	as_entry.next = body->next_isd_as;

	// HopEntry
	as_entry.hop_entry.hop_field = hop_field_from_proto(*body->hop_entry->hop_field);
	as_entry.hop_entry.ingress_mtu = static_cast<std::uint16_t>(body->hop_entry->ingress_mtu);

	// Peer entries
	if (body->n_peer_entries > 0) {
		// csnet keeps the number of peer entries in 16 bits
		const auto count = static_cast<std::uint16_t>(body->n_peer_entries);
		as_entry.peer_entries.reserve(count);
		for (std::uint16_t k = 0; k < count; k++) {
			const Proto__ControlPlane__V1__PeerEntry *pb_peer = body->peer_entries[k];
			if (pb_peer == nullptr || pb_peer->hop_field == nullptr) {
				return fail(SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID);
			}
			PeerEntry peer;
			peer.hop_field = hop_field_from_proto(*pb_peer->hop_field);
			peer.peer = static_cast<scion_ia>(pb_peer->peer_isd_as);
			peer.peer_interface = static_cast<std::uint16_t>(pb_peer->peer_interface);
			peer.peer_mtu = static_cast<std::uint16_t>(pb_peer->peer_mtu);
			as_entry.peer_entries.push_back(peer);
		}
	}

	as_entry.mtu = static_cast<std::uint16_t>(body->mtu);

	if (body->extensions != nullptr && body->extensions->static_info != nullptr) {
		static_info_from_proto(*body->extensions->static_info, as_entry.extensions.static_info);
	}

	return as_entry;
}

// The certificate chains that verified the AS entries of the segments of one lookup
using ChainCache = std::vector<pki::CertChain>;

// Returns the verified chain of an AS with a subject key ID, from the cache or else from the control service, after
// updating the TRCs of the network to the one that the key ID refers to
Result<const pki::CertChain *> get_chain(
	const Network &net, ChainCache &cache, const Proto__ControlPlane__V1__VerificationKeyID &key_id, std::time_t now)
{
	const std::span<const std::uint8_t> subject_key_id(key_id.subject_key_id.data, key_id.subject_key_id.len);
	for (const pki::CertChain &chain : cache) {
		const std::span<const std::uint8_t> chain_key_id = chain.subject_key_id();
		if (chain.ia == key_id.isd_as && std::ranges::equal(chain_key_id, subject_key_id)) {
			return &chain;
		}
	}

	// The signer refers to the latest TRC that it had, which the network may not have yet. If the network cannot
	// update its TRCs, the chain may still be verified against the TRCs that it has.
	const Error err = network_update_trcs(net, ia_get_isd(key_id.isd_as), key_id.trc_base, key_id.trc_serial, now);
	if (err == SCION_ERR_MEM_ALLOC_FAIL) {
		return fail(err);
	}

	auto chain = network_fetch_chain(net, key_id.isd_as, subject_key_id, now);
	if (!chain) {
		return fail(chain.error());
	}

	cache.push_back(std::move(*chain));
	return &cache.back();
}

/*
 * Verifies the signature of an AS entry over the parts of its signature input: its header and body, and the associated
 * data in the remaining parts.
 */
Error verify_as_entry(const Network &net, ChainCache &cache, const Proto__Crypto__V1__SignedMessage &signed_msg,
	std::span<const iovec> parts, std::time_t now)
{
	std::size_t associated_data_len = 0;
	for (std::size_t i = 1; i < parts.size(); i++) {
		associated_data_len += parts[i].iov_len;
	}

	HeaderAndBody header_and_body(proto__crypto__v1__header_and_body_internal__unpack(
		nullptr, signed_msg.header_and_body.len, signed_msg.header_and_body.data));
	if (header_and_body == nullptr) {
		return SCION_ERR_SIGNATURE_INVALID;
	}

	Header header(proto__crypto__v1__header__unpack(
		nullptr, header_and_body->header.len, header_and_body->header.data));
	AsEntrySignedBody body(proto__control_plane__v1__asentry_signed_body__unpack(
		nullptr, header_and_body->body.len, header_and_body->body.data));
	VerificationKeyId key_id;
	if (header != nullptr) {
		key_id.reset(proto__control_plane__v1__verification_key_id__unpack(
			nullptr, header->verification_key_id.len, header->verification_key_id.data));
	}

	// The AS that created the entry signed it, with the associated data that the header announces
	if (header == nullptr || body == nullptr || key_id == nullptr || key_id->isd_as != body->isd_as
		|| header->associated_data_length < 0
		|| static_cast<std::size_t>(header->associated_data_length) != associated_data_len) {
		return SCION_ERR_SIGNATURE_INVALID;
	}

	auto chain = get_chain(net, cache, *key_id, now);
	if (!chain) {
		return chain.error();
	}

	return pki::cert_chain_verify_signature(**chain, static_cast<int>(header->signature_algorithm), parts,
		{ signed_msg.signature.data, signed_msg.signature.len });
}

/*
 * Verifies the signatures of the AS entries of a segment. The signature input of an AS entry is its header and body,
 * followed by the segment information and the header, body and signature of each AS entry before it.
 */
Error verify_segment(
	const Network &net, ChainCache &cache, const Proto__ControlPlane__V1__PathSegment &segment, std::time_t now)
{
	if (segment.n_as_entries == 0) {
		return SCION_ERR_SIGNATURE_INVALID;
	}

	std::vector<iovec> parts(2 + 2 * segment.n_as_entries);
	parts[1] = iovec{ segment.segment_info.data, segment.segment_info.len };

	for (std::size_t i = 0; i < segment.n_as_entries; i++) {
		const Proto__Crypto__V1__SignedMessage *signed_msg = segment.as_entries[i]->signed_;
		if (signed_msg == nullptr) {
			return SCION_ERR_SIGNATURE_INVALID;
		}

		parts[0] = iovec{ signed_msg->header_and_body.data, signed_msg->header_and_body.len };
		const Error err = verify_as_entry(net, cache, *signed_msg, { parts.data(), 2 + 2 * i }, now);
		if (err != kOk) {
			return err;
		}

		parts[2 + 2 * i] = parts[0];
		parts[3 + 2 * i] = iovec{ signed_msg->signature.data, signed_msg->signature.len };
	}

	return kOk;
}

// Converts the first entry of the segments of a response, which holds the segments of one type. If the network has
// TRCs, the segments that cannot be verified are left out.
Result<PathSegmentList> protobuf_to_path_segments(
	const Network &net, const Proto__ControlPlane__V1__SegmentsResponse &pb_seg_response)
{
	const Proto__ControlPlane__V1__SegmentsResponse__SegmentsEntry *entry = pb_seg_response.segments[0];
	if (entry == nullptr || entry->value == nullptr || (entry->value->n_segments > 0 && entry->value->segments == nullptr)) {
		return fail(SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID);
	}

	PathSegmentList result;
	result.type = static_cast<SegmentType>(entry->key);

	// Without TRCs, the segments cannot be verified, see scion_network_load_trcs()
	const bool verify = network_has_trcs(net);
	static std::atomic_flag warned = ATOMIC_FLAG_INIT;
	if (!verify && !warned.test_and_set()) {
		(void)std::fprintf(stderr, "WARNING: the path segments are not verified, as the network has no TRCs\n");
	}

	const std::time_t now = std::time(nullptr);
	ChainCache cache;

	const Proto__ControlPlane__V1__SegmentsResponse__Segments *pb_segs_list = entry->value;
	result.segments.reserve(pb_segs_list->n_segments);
	for (size_t i = 0; i < pb_segs_list->n_segments; i++) {
		const Proto__ControlPlane__V1__PathSegment *curr_pb_seg = pb_segs_list->segments[i];
		if (curr_pb_seg == nullptr || (curr_pb_seg->n_as_entries > 0 && curr_pb_seg->as_entries == nullptr)) {
			return fail(SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID);
		}
		for (size_t j = 0; j < curr_pb_seg->n_as_entries; j++) {
			if (curr_pb_seg->as_entries[j] == nullptr) {
				return fail(SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID);
			}
		}

		if (verify) {
			const Error err = verify_segment(net, cache, *curr_pb_seg, now);
			if (err == SCION_ERR_MEM_ALLOC_FAIL) {
				return fail(err);
			}
			if (err != kOk) {
				(void)std::fprintf(stderr, "Ignoring a path segment that cannot be verified (%s, code %d)\n",
					scion_strerror(err), err);
				continue;
			}
		}

		PathSegment pathseg;

		// SegmentInfo
		SegmentInformation info(proto__control_plane__v1__segment_information__unpack(
			nullptr, curr_pb_seg->segment_info.len, curr_pb_seg->segment_info.data));
		if (!info) {
			return fail(SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID);
		}
		pathseg.info.timestamp = info->timestamp;
		// Note: In the GO proto definition the segment ID is uint32. However, in the SCION dataplane specification
		// the segment ID is only 16-bit wide. Hence, it is cast down to 16-bit here.
		pathseg.info.segment_id = static_cast<std::uint16_t>(info->segment_id);

		// ASEntries
		pathseg.as_entries.reserve(curr_pb_seg->n_as_entries);
		for (size_t j = 0; j < curr_pb_seg->n_as_entries; j++) {
			auto as_entry = as_entry_from_proto(*curr_pb_seg->as_entries[j]);
			if (!as_entry) {
				return fail(as_entry.error());
			}
			pathseg.as_entries.push_back(std::move(*as_entry));
		}

		result.segments.push_back(std::move(pathseg));
	}

	return result;
}

// Makes the segment lookup call for a pair of ASes.
Result<rpc::Response> lookup(const Topology &topology, scion_ia src, scion_ia dst)
{
	Proto__ControlPlane__V1__SegmentsRequest seg_req = PROTO__CONTROL_PLANE__V1__SEGMENTS_REQUEST__INIT;
	seg_req.src_isd_as = src;
	seg_req.dst_isd_as = dst;

	std::vector<std::uint8_t> msg_buf(proto__control_plane__v1__segments_request__get_packed_size(&seg_req));
	(void)proto__control_plane__v1__segments_request__pack(&seg_req, msg_buf.data());

	return rpc::request(
		reinterpret_cast<const sockaddr *>(&topology.cs_addr), topology.cs_addr_len, kSegmentsPath, msg_buf);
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
	auto response = lookup(*network.topology, src, dst);
	if (!response) {
		return fail(response.error());
	}

	if (response->grpc_status != 0) {
		return fail(rpc::grpc_status_to_error(response->grpc_status));
	}

	SegmentsResponse pb_response(proto__control_plane__v1__segments_response__unpack(
		nullptr, response->message.size(), response->message.data()));
	if (!pb_response) {
		return fail(SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID);
	}

	if (pb_response->n_segments > 0) {
		return protobuf_to_path_segments(network, *pb_response);
	}
	return PathSegmentList{};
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

	auto response = lookup(topology, ia_to_wildcard(src), dst);
	if (!response) {
		return fail(response.error());
	}

	if (single_isd) {
		if (response->grpc_status != 0) {
			return fail(rpc::grpc_status_to_error(response->grpc_status));
		}

		SegmentsResponse pb_response(proto__control_plane__v1__segments_response__unpack(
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

std::size_t byte_size(const PathSegmentList &list) noexcept
{
	std::size_t size = sizeof(list);
	size += list.segments.size() * sizeof(PathSegment);
	for (const PathSegment &segment : list.segments) {
		size += byte_size(segment) - sizeof(PathSegment);
	}
	return size;
}

} // namespace scion
