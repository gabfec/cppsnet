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

#include "scion/scion_path.h"

#include <algorithm>
#include <cassert>
#include <cinttypes>
#include <cstdio>
#include <cstring>
#include <new>

#include "data_plane/path.hpp"
#include "util/endian.hpp"

namespace scion
{

// ---------------------------------------------------------------------------------------------------------------
// Meta header, serialization and deserialization of paths

void path_meta_hdr_serialize(std::span<std::uint8_t, kMetaLen> buf, const PathMetaHdr &hdr) noexcept
{
	std::uint32_t line = static_cast<std::uint32_t>(hdr.curr_inf) << 30
						 | static_cast<std::uint32_t>(hdr.curr_hf & 0x3f) << 24;
	line |= static_cast<std::uint32_t>(hdr.seg_len[0] & 0x3f) << 12;
	line |= static_cast<std::uint32_t>(hdr.seg_len[1] & 0x3f) << 6;
	line |= static_cast<std::uint32_t>(hdr.seg_len[2] & 0x3f);
	store_be32(buf.data(), line);
}

PathMetaHdr path_meta_hdr_deserialize(std::span<const std::uint8_t, kMetaLen> buf) noexcept
{
	const std::uint32_t line = load_be32(buf.data());

	PathMetaHdr hdr;
	hdr.curr_inf = static_cast<std::uint8_t>(line >> 30);
	hdr.curr_hf = static_cast<std::uint8_t>((line >> 24) & 0x3f);
	hdr.seg_len[0] = static_cast<std::uint8_t>((line >> 12) & 0x3f);
	hdr.seg_len[1] = static_cast<std::uint8_t>((line >> 6) & 0x3f);
	hdr.seg_len[2] = static_cast<std::uint8_t>(line & 0x3f);
	return hdr;
}

Error path_serialize(const PathMetaHdr &hdr, std::span<const InfoField> info_fields,
	std::span<const HopField> hop_fields, std::span<std::uint8_t> buf)
{
	const std::size_t length = kMetaLen + info_fields.size() * kInfoLen + hop_fields.size() * kHopLen;
	if (buf.size() < length) {
		return SCION_ERR_BUF_TOO_SMALL;
	}

	std::uint8_t *out = buf.data();
	path_meta_hdr_serialize(std::span<std::uint8_t, kMetaLen>(out, kMetaLen), hdr);
	out += kMetaLen;

	for (const InfoField &info_field : info_fields) {
		info_field_serialize(std::span<std::uint8_t, kInfoLen>(out, kInfoLen), info_field);
		out += kInfoLen;
	}

	for (const HopField &hop_field : hop_fields) {
		hop_field_serialize(std::span<std::uint8_t, kHopLen>(out, kHopLen), hop_field);
		out += kHopLen;
	}
	return kOk;
}

Result<PathRaw> path_raw_init(
	const PathMetaHdr &hdr, std::span<const InfoField> info_fields, std::span<const HopField> hop_fields)
{
	PathRaw raw(kMetaLen + info_fields.size() * kInfoLen + hop_fields.size() * kHopLen);
	const Error err = path_serialize(hdr, info_fields, hop_fields, raw);
	if (err != kOk) {
		return fail(err);
	}
	return raw;
}

namespace
{

// Reads the meta header and calculates how many info and hop fields the path has.
Error path_count_fields(std::span<const std::uint8_t> buf, PathMetaHdr &hdr, std::uint8_t &num_inf, std::uint8_t &num_hf)
{
	if (buf.size() < kMetaLen) {
		return SCION_ERR_NOT_ENOUGH_DATA;
	}

	hdr = path_meta_hdr_deserialize(std::span<const std::uint8_t, kMetaLen>(buf.data(), kMetaLen));

	num_inf = 0;
	num_hf = 0;
	// Calculate num_inf and num_hf
	for (int i = 2; i >= 0; i--) {
		const auto seg_len = hdr.seg_len[static_cast<std::size_t>(i)];
		if (seg_len == 0 && num_inf > 0) {
			return SCION_ERR_META_HDR_INVALID;
		}
		if (seg_len > 0 && num_inf == 0) {
			num_inf = static_cast<std::uint8_t>(i + 1);
		}
		num_hf = static_cast<std::uint8_t>(num_hf + seg_len);
	}

	if (buf.size() < kMetaLen + std::size_t{ num_inf } * kInfoLen + std::size_t{ num_hf } * kHopLen) {
		return SCION_ERR_NOT_ENOUGH_DATA;
	}

	return kOk;
}

// Reverses the order of the fields of the given length in the raw path.
void reverse_fields(std::uint8_t *fields, std::size_t num_fields, std::size_t len)
{
	for (std::size_t i = 0; i < num_fields / 2; i++) {
		std::swap_ranges(fields + i * len, fields + (i + 1) * len, fields + (num_fields - 1 - i) * len);
	}
}

} // namespace

Error path_deserialize(std::span<const std::uint8_t> buf, PathFields &fields)
{
	const Error err = path_count_fields(buf, fields.hdr, fields.num_inf, fields.num_hf);
	if (err != kOk) {
		return err;
	}

	if (fields.num_hf > kMaxHops) {
		return SCION_ERR_META_HDR_INVALID;
	}

	const std::uint8_t *in = buf.data() + kMetaLen;
	for (std::size_t i = 0; i < fields.num_inf; i++) {
		fields.info_fields[i] = info_field_deserialize(std::span<const std::uint8_t, kInfoLen>(in, kInfoLen));
		in += kInfoLen;
	}

	for (std::size_t i = 0; i < fields.num_hf; i++) {
		fields.hop_fields[i] = hop_field_deserialize(std::span<const std::uint8_t, kHopLen>(in, kHopLen));
		in += kHopLen;
	}
	return kOk;
}

Error path_raw_reverse(PathRaw &path)
{
	if (path.empty()) {
		// Empty path
		return kOk;
	}

	PathMetaHdr hdr;
	std::uint8_t num_inf;
	std::uint8_t num_hf;
	const Error err = path_count_fields(path, hdr, num_inf, num_hf);
	if (err != kOk) {
		return err;
	}

	std::uint8_t *info_fields = path.data() + kMetaLen;
	std::uint8_t *hop_fields = info_fields + std::size_t{ num_inf } * kInfoLen;

	// reverse cons dir flag
	for (std::size_t i = 0; i < num_inf; i++) {
		info_fields[i * kInfoLen] ^= kInfoFlagConsDir;
	}

	// reverse info fields
	reverse_fields(info_fields, num_inf, kInfoLen);
	if (num_inf == 3) {
		std::swap(hdr.seg_len[0], hdr.seg_len[2]);
	} else if (num_inf == 2) {
		std::swap(hdr.seg_len[0], hdr.seg_len[1]);
	}

	// reverse hop fields
	reverse_fields(hop_fields, num_hf, kHopLen);

	// Update curr_inf and curr_hf
	// We don't simply reset to 0, as it might not be 0 if we are not the last hop in the path.
	hdr.curr_inf = static_cast<std::uint8_t>(num_inf - hdr.curr_inf - 1);
	hdr.curr_hf = static_cast<std::uint8_t>(num_hf - hdr.curr_hf - 1);

	path_meta_hdr_serialize(std::span<std::uint8_t, kMetaLen>(path.data(), kMetaLen), hdr);
	return kOk;
}

Result<std::unique_ptr<Path>> path_create()
{
	std::unique_ptr<Path> path(new (std::nothrow) Path);
	if (path == nullptr) {
		return fail(SCION_ERR_MEM_ALLOC_FAIL);
	}

	// The buffer fits the longest SCION path, so receiving a packet on the path does not allocate memory
	path->raw_path.reserve(kMaxPathLen);
	return path;
}

Error path_set_raw(Path &path, scion_ia src, scion_ia dst, PathType path_type, std::span<const std::uint8_t> raw)
{
	// The buffer fits the longest SCION path, so a path that packets are received on is not grown again
	if (raw.size() > path.raw_path.capacity()) {
		path.raw_path.reserve(std::max(raw.size(), kMaxPathLen));
	}
	path.raw_path.assign(raw.begin(), raw.end());

	path.src = src;
	path.dst = dst;
	path.path_type = path_type;
	path.metadata.reset();
	path.weight = 0;
	path.down_since = 0;

	return kOk;
}

// ---------------------------------------------------------------------------------------------------------------
// Router alert

namespace
{

std::uint16_t arrival_interface(const InfoField &info_field, const HopField &hop_field)
{
	return info_field.cons_dir ? hop_field.cons_ingress : hop_field.cons_egress;
}

std::uint16_t departure_interface(const InfoField &info_field, const HopField &hop_field)
{
	return info_field.cons_dir ? hop_field.cons_egress : hop_field.cons_ingress;
}

bool is_shortcut(const InfoField &info_field, const HopField &last_hop_field, const InfoField &next_info_field,
	const HopField &next_hop_field)
{
	return !info_field.peer && departure_interface(info_field, last_hop_field) != 0
		   && arrival_interface(next_info_field, next_hop_field) != 0;
}

// The hop field with the index in the raw path.
std::uint8_t *hop_field_at(std::uint8_t *raw, std::uint8_t num_inf, std::size_t index)
{
	return raw + kMetaLen + std::size_t{ num_inf } * kInfoLen + index * kHopLen;
}

// Reads the hop field with the index from the raw path.
HopField load_hop_field(std::uint8_t *raw, std::uint8_t num_inf, std::size_t index)
{
	return hop_field_deserialize(std::span<const std::uint8_t, kHopLen>(hop_field_at(raw, num_inf, index), kHopLen));
}

// Sets the router alert flag of the hop field of an interface in place, without deserializing the whole path.
Error set_router_alert(Path &path, std::size_t interface_index)
{
	if (path.path_type != PathType::Scion) {
		return SCION_ERR_PATH_TYPE_INVALID;
	}

	assert(!path.raw_path.empty());

	std::uint8_t *raw = path.raw_path.data();
	PathMetaHdr hdr;
	std::uint8_t num_inf;
	std::uint8_t num_hf;
	const Error err = path_count_fields(path.raw_path, hdr, num_inf, num_hf);
	if (err != kOk) {
		return err;
	}

	std::array<InfoField, kMaxInfs> info_fields;
	for (std::size_t i = 0; i < num_inf; i++) {
		info_fields[i] = info_field_deserialize(
			std::span<const std::uint8_t, kInfoLen>(raw + kMetaLen + i * kInfoLen, kInfoLen));
	}

	// The hop fields are in the order the packet travels, also in a segment that is not traversed in its
	// construction direction. Count the interfaces in that order, like the path metadata does.
	bool found = false;
	std::size_t index = 0;
	std::size_t first_hop = 0;
	std::size_t found_hop = 0;
	std::uint8_t found_alert = 0;
	for (std::size_t segment = 0; segment < num_inf && !found; segment++) {
		const InfoField &info_field = info_fields[segment];
		const std::size_t segment_len = hdr.seg_len[segment];
		const bool has_next_segment = segment + 1 < num_inf;

		for (std::size_t i = 0; i < segment_len && !found; i++) {
			const HopField hop_field = load_hop_field(raw, num_inf, first_hop + i);

			bool arrival_used = arrival_interface(info_field, hop_field) != 0;
			bool departure_used = departure_interface(info_field, hop_field) != 0;

			if (i == 0 && segment > 0) {
				const HopField last_hop_field = load_hop_field(raw, num_inf, first_hop - 1);
				if (is_shortcut(info_fields[segment - 1], last_hop_field, info_field, hop_field)) {
					arrival_used = false;
				}
			}
			if (i + 1 == segment_len && has_next_segment) {
				const HopField next_hop_field = load_hop_field(raw, num_inf, first_hop + segment_len);
				if (is_shortcut(info_field, hop_field, info_fields[segment + 1], next_hop_field)) {
					departure_used = false;
				}
			}

			// The ingress flag is for the router of the construction ingress interface, the egress flag for
			// the router of the construction egress interface.
			if (arrival_used) {
				if (index == interface_index) {
					found_hop = first_hop + i;
					found_alert = info_field.cons_dir ? kHopFlagIngressRouterAlert : kHopFlagEgressRouterAlert;
					found = true;
				}
				index++;
			}
			if (departure_used && !found) {
				if (index == interface_index) {
					found_hop = first_hop + i;
					found_alert = info_field.cons_dir ? kHopFlagEgressRouterAlert : kHopFlagIngressRouterAlert;
					found = true;
				}
				index++;
			}
		}

		first_hop += segment_len;
	}

	if (!found) {
		return SCION_ERR_INDEX_OUT_OF_RANGE;
	}

	// Only the hop field of the interface has an alert, the others lose theirs
	constexpr std::uint8_t kAlerts = kHopFlagIngressRouterAlert | kHopFlagEgressRouterAlert;
	for (std::size_t i = 0; i < num_hf; i++) {
		std::uint8_t *flags = hop_field_at(raw, num_inf, i);
		*flags = static_cast<std::uint8_t>(*flags & ~kAlerts);
	}
	*hop_field_at(raw, num_inf, found_hop) |= found_alert;

	return kOk;
}

} // namespace

Error path_set_router_alert(Path &path, std::size_t interface_index)
{
	return set_router_alert(path, interface_index);
}

// ---------------------------------------------------------------------------------------------------------------
// Comparing paths

bool path_is_same(const Path &a, const Path &b)
{
	const PathMetadata *meta_a = a.metadata.get();
	const PathMetadata *meta_b = b.metadata.get();

	if (meta_a == nullptr || meta_b == nullptr) {
		return meta_a == meta_b && a.path_type == b.path_type;
	}
	if (meta_a->interfaces.size() != meta_b->interfaces.size()) {
		return false;
	}
	for (std::size_t i = 0; i < meta_a->interfaces.size(); i++) {
		const scion_path_interface &interface_a = meta_a->interfaces[i];
		const scion_path_interface &interface_b = meta_b->interfaces[i];
		if (interface_a.ia != interface_b.ia || interface_a.id != interface_b.id) {
			return false;
		}
	}
	return true;
}

namespace
{

bool path_uses_interface(const PathMetadata &meta, scion_ia ia, scion_ifid id)
{
	return std::any_of(meta.interfaces.begin(), meta.interfaces.end(),
		[&](const scion_path_interface &intf) { return intf.ia == ia && intf.id == id; });
}

bool path_uses_connection(const PathMetadata &meta, scion_ia ia, scion_ifid one, scion_ifid other)
{
	for (std::size_t i = 0; i + 1 < meta.interfaces.size(); i++) {
		const scion_path_interface &first = meta.interfaces[i];
		const scion_path_interface &second = meta.interfaces[i + 1];
		if (first.ia == ia && second.ia == ia
			&& ((first.id == one && second.id == other) || (first.id == other && second.id == one))) {
			return true;
		}
	}
	return false;
}

} // namespace

bool path_is_affected_by_scmp_error(const Path &path, const scion_scmp_error &error)
{
	const PathMetadata *meta = path.metadata.get();
	if (meta == nullptr) {
		return false;
	}

	switch (error.type) {
	case SCION_SCMP_TYPE_EXTERNAL_INTERFACE_DOWN:
		return path_uses_interface(
			*meta, error.info.external_interface_down.ia, error.info.external_interface_down.interface);
	case SCION_SCMP_TYPE_INTERNAL_CONNECTIVITY_DOWN:
		return path_uses_connection(*meta, error.info.internal_connectivity_down.ia,
			error.info.internal_connectivity_down.ingress_interface,
			error.info.internal_connectivity_down.egress_interface);
	default:
		return false;
	}
}

// ---------------------------------------------------------------------------------------------------------------
// Printing

void path_print_interfaces(std::span<const scion_path_interface> interfaces)
{
	if (interfaces.size() < 2) {
		return;
	}

	// Print first AS
	const scion_path_interface *intf = &interfaces[0];
	scion_ia_print(intf->ia);
	(void)std::printf(" %" PRIu64 ">", static_cast<std::uint64_t>(intf->id));

	// Print Intermediate ASes
	for (std::size_t i = 0; i < (interfaces.size() - 2) / 2; i++) {
		const scion_path_interface &in_intf = interfaces[i * 2 + 1];
		const scion_path_interface &out_intf = interfaces[i * 2 + 2];
		(void)std::printf("%" PRIu64 " ", static_cast<std::uint64_t>(in_intf.id));
		scion_ia_print(in_intf.ia);
		(void)std::printf(" %" PRIu64 ">", static_cast<std::uint64_t>(out_intf.id));
	}

	// Print last AS
	intf = &interfaces[interfaces.size() - 1];
	(void)std::printf("%" PRIu64 " ", static_cast<std::uint64_t>(intf->id));
	scion_ia_print(intf->ia);
}

std::uint32_t path_byte_size(const Path &path, bool print_details)
{
	std::size_t size = sizeof(Path);
	const std::size_t raw_size = path.raw_path.size();
	size += raw_size;

	std::size_t meta_size = 0;
	if (path.metadata) {
		const PathMetadata &meta = *path.metadata;
		meta_size += sizeof(PathMetadata);
		meta_size += meta.ases.size() * sizeof(scion_ia);
		meta_size += meta.interfaces.size() * sizeof(scion_path_interface);
		meta_size += meta.latencies.size() * sizeof(timeval);
		meta_size += meta.bandwidths.size() * sizeof(std::uint64_t);
		meta_size += meta.geo.size() * sizeof(GeoCoordinates);
		meta_size += meta.link_types.size() * sizeof(scion_link_type);
		meta_size += meta.internal_hops.size() * sizeof(std::uint32_t);
		for (const GeoCoordinates &geo : meta.geo) {
			if (geo.address) {
				meta_size += geo.address->size();
			}
		}
		for (const std::string &note : meta.notes) {
			meta_size += note.size();
		}
	}
	size += meta_size;

	if (print_details) {
		(void)std::printf("Path size: %zu bytes (struct: %zu, raw path: %zu, metadata: %zu)\n", size, sizeof(Path),
			raw_size, meta_size);
	}

	return static_cast<std::uint32_t>(size);
}

Error path_reverse(Path &path)
{
	std::swap(path.src, path.dst);

	if (path.path_type == PathType::Empty) {
		// Nothing to change
		return kOk;
	}

	if (path.path_type == PathType::Scion) {
		const Error ret = path_raw_reverse(path.raw_path);
		if (ret != kOk) {
			return ret;
		}

		path.metadata.reset();
		return kOk;
	}

	return SCION_ERR_PATH_TYPE_INVALID;
}

std::size_t path_numhops(const Path &path) noexcept
{
	if (path.path_type == PathType::Empty || !path.metadata) {
		return 0;
	}
	return (path.metadata->interfaces.size() / 2) + 1;
}

void path_print(const Path *path)
{
	if (!path) {
		return;
	}

	if (path->path_type == PathType::Empty) {
		(void)std::printf("Hops: Empty Path\n");
	} else if (path->path_type == PathType::Scion) {
		if (!path->metadata) {
			(void)std::printf("Hops: Unknown (no metadata)\n");
			return;
		}
		(void)std::printf("Hops: [");
		path_print_interfaces(path->metadata->interfaces);
		(void)std::printf("] MTU: %" PRIu32 "\n", path->metadata->mtu);
	}
}

} // namespace scion

// ---------------------------------------------------------------------------------------------------------------
// C API

extern "C" {

int scion_path_create(struct scion_path **path)
{
	assert(path);

	auto created = scion::path_create();
	if (!created) {
		return created.error();
	}

	*path = created->release();
	return 0;
}

void scion_path_free(struct scion_path *path)
{
	delete path;
}

int scion_path_reverse(struct scion_path *path)
{
	assert(path);

	return scion::path_reverse(*path);
}

int scion_path_set_router_alert(struct scion_path *path, size_t interface_index)
{
	assert(path);

	return scion::path_set_router_alert(*path, interface_index);
}

void scion_path_print(const struct scion_path *path)
{
	scion::path_print(path);
}

size_t scion_path_get_numhops(const struct scion_path *path)
{
	assert(path != nullptr);

	return scion::path_numhops(*path);
}

const struct scion_path_metadata *scion_path_get_metadata(const struct scion_path *path)
{
	assert(path);

	if (!path->metadata) {
		return nullptr;
	}
	return path->metadata->c_view();
}

void scion_path_print_metadata(const struct scion_path *path)
{
	assert(path);

	scion::path_metadata_print(path->metadata.get());
}

bool scion_path_is_down(const struct scion_path *path)
{
	assert(path);

	return path->down_since != 0;
}

} // extern "C"
