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
#include "control_plane/control_plane.hpp"
#include "control_plane/network_trcs.hpp"
#include "control_plane/pki/cert_chain.hpp"
#include "proto/control_plane/v1/cppki.pb-c.h"
#include "proto/control_plane/v1/seg.pb-c.h"
#include "util/protobuf.hpp"

namespace scion {

namespace {

using SegmentInformation = Message<Proto__ControlPlane__V1__SegmentInformation,
	proto__control_plane__v1__segment_information__free_unpacked>;
using HeaderAndBody = Message<Proto__Crypto__V1__HeaderAndBodyInternal,
	proto__crypto__v1__header_and_body_internal__free_unpacked>;
using AsEntrySignedBody = Message<Proto__ControlPlane__V1__ASEntrySignedBody,
	proto__control_plane__v1__asentry_signed_body__free_unpacked>;
using Header = Message<Proto__Crypto__V1__Header, proto__crypto__v1__header__free_unpacked>;
using VerificationKeyId = Message<Proto__ControlPlane__V1__VerificationKeyID,
	proto__control_plane__v1__verification_key_id__free_unpacked>;

// Converts a hop field, and fails if it is missing or its MAC does not have the length of a MAC
Result<HopField> hop_field_from_proto(const Proto__ControlPlane__V1__HopField *pb)
{
	HopField hop_field;
	if (pb == nullptr || pb->mac.len != hop_field.mac.size()) {
		return fail(SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID);
	}
	hop_field.exp_time = static_cast<std::uint8_t>(pb->exp_time);
	hop_field.cons_ingress = static_cast<std::uint16_t>(pb->ingress);
	hop_field.cons_egress = static_cast<std::uint16_t>(pb->egress);
	std::memcpy(hop_field.mac.data(), pb->mac.data, hop_field.mac.size());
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
		const Proto__ControlPlane__V1__GeoCoordinates *value = pb.geo[k]->value;
		if (value == nullptr) {
			continue;
		}
		GeoCoordinates geo;
		geo.latitude = value->latitude;
		geo.longitude = value->longitude;
		if (value->address != nullptr) {
			geo.address = std::string(value->address);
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
	if (!body || body->hop_entry == nullptr || body->n_peer_entries > UINT16_MAX) {
		return fail(SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID);
	}

	AsEntry as_entry;
	as_entry.local = body->isd_as;
	as_entry.next = body->next_isd_as;

	// HopEntry
	auto hop_field = hop_field_from_proto(body->hop_entry->hop_field);
	if (!hop_field) {
		return fail(hop_field.error());
	}
	as_entry.hop_entry.hop_field = *hop_field;
	as_entry.hop_entry.ingress_mtu = static_cast<std::uint16_t>(body->hop_entry->ingress_mtu);

	// Peer entries (csnet keeps their number in 16 bits)
	as_entry.peer_entries.reserve(body->n_peer_entries);
	for (std::size_t k = 0; k < body->n_peer_entries; k++) {
		const Proto__ControlPlane__V1__PeerEntry *pb_peer = body->peer_entries[k];
		if (pb_peer == nullptr) {
			return fail(SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID);
		}
		auto peer_hop_field = hop_field_from_proto(pb_peer->hop_field);
		if (!peer_hop_field) {
			return fail(peer_hop_field.error());
		}
		PeerEntry peer;
		peer.hop_field = *peer_hop_field;
		peer.peer = static_cast<scion_ia>(pb_peer->peer_isd_as);
		peer.peer_interface = static_cast<std::uint16_t>(pb_peer->peer_interface);
		peer.peer_mtu = static_cast<std::uint16_t>(pb_peer->peer_mtu);
		as_entry.peer_entries.push_back(peer);
	}

	as_entry.mtu = static_cast<std::uint16_t>(body->mtu);

	if (body->extensions != nullptr && body->extensions->static_info != nullptr) {
		static_info_from_proto(*body->extensions->static_info, as_entry.extensions.static_info);
	}

	return as_entry;
}

// The certificate chains that verified the AS entries of the segments of one lookup
using ChainCache = std::vector<pki::CertChain>;

// Returns the verified chain of an AS with a subject key ID, from the cache or else from the control plane, after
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

	auto chain = fetch_chain(net, key_id.isd_as, subject_key_id, now);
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

// Whether the pointers of a segment that protobuf-c unpacked are set
bool well_formed(const Proto__ControlPlane__V1__PathSegment *segment)
{
	if (segment == nullptr || (segment->n_as_entries > 0 && segment->as_entries == nullptr)) {
		return false;
	}
	for (std::size_t j = 0; j < segment->n_as_entries; j++) {
		if (segment->as_entries[j] == nullptr) {
			return false;
		}
	}
	return true;
}

// Converts a path segment. SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID if the segment is malformed.
Result<PathSegment> segment_from_proto(const Proto__ControlPlane__V1__PathSegment &pb_segment)
{
	SegmentInformation info(proto__control_plane__v1__segment_information__unpack(
		nullptr, pb_segment.segment_info.len, pb_segment.segment_info.data));
	if (!info) {
		return fail(SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID);
	}

	PathSegment pathseg;
	pathseg.info.timestamp = info->timestamp;
	// Note: In the GO proto definition the segment ID is uint32. However, in the SCION dataplane specification
	// the segment ID is only 16-bit wide. Hence, it is cast down to 16-bit here.
	pathseg.info.segment_id = static_cast<std::uint16_t>(info->segment_id);

	pathseg.as_entries.reserve(pb_segment.n_as_entries);
	for (std::size_t j = 0; j < pb_segment.n_as_entries; j++) {
		auto as_entry = as_entry_from_proto(*pb_segment.as_entries[j]);
		if (!as_entry) {
			return fail(as_entry.error());
		}
		pathseg.as_entries.push_back(std::move(*as_entry));
	}
	return pathseg;
}

} // namespace

Result<PathSegmentList> path_segments_from_protobuf(
	const Network &net, std::span<Proto__ControlPlane__V1__PathSegment *const> pb_segments)
{
	PathSegmentList result;

	// Without TRCs, the segments cannot be verified, see scion_network_load_trcs()
	const bool verify = network_has_trcs(net);
	static std::atomic_flag warned = ATOMIC_FLAG_INIT;
	if (!verify && !warned.test_and_set()) {
		(void)std::fprintf(stderr, "WARNING: the path segments are not verified, as the network has no TRCs\n");
	}

	const std::time_t now = std::time(nullptr);
	ChainCache cache;

	result.segments.reserve(pb_segments.size());
	for (const Proto__ControlPlane__V1__PathSegment *curr_pb_seg : pb_segments) {
		// A segment without the pointers of its AS entries is malformed, see below
		if (!well_formed(curr_pb_seg)) {
			continue;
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

		// A malformed segment, which a network without TRCs does not verify, is left out
		auto pathseg = segment_from_proto(*curr_pb_seg);
		if (!pathseg && pathseg.error() == SCION_ERR_MEM_ALLOC_FAIL) {
			return fail(pathseg.error());
		}
		if (!pathseg) {
			continue;
		}
		result.segments.push_back(std::move(*pathseg));
	}

	return result;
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
