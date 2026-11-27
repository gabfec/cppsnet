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

#include "control_plane/path_metadata.hpp"

#include <scion/scion.h>
#include <scion/scion_path.h>

#include <algorithm>
#include <cassert>
#include <cinttypes>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <ctime>
#include <functional>
#include <memory>
#include <new>
#include <optional>
#include <span>
#include <string>
#include <type_traits>
#include <unordered_map>
#include <utility>
#include <vector>

#include "common/as_entry.hpp"
#include "util/timeval.hpp"

namespace scion
{

namespace
{

// The values of the entries that are not known, see the documentation of PathMetadata.
constexpr timeval kLatencyUnset = { .tv_sec = 0, .tv_usec = -1 };
constexpr std::uint64_t kBandwidthUnset = 0;
constexpr std::uint32_t kInternalHopsUnset = 0;

/** An interface of an AS: the key of the maps of interface information. */
struct InterfaceKey {
	std::uint64_t ia;
	std::uint64_t id;

	friend bool operator==(const InterfaceKey &, const InterfaceKey &) = default;
};

InterfaceKey interface_key(const scion_path_interface &interface)
{
	return { interface.ia, interface.id };
}

/** The key of a hop between two interfaces: the order of the two interfaces does not matter. */
struct HopKey {
	InterfaceKey low;
	InterfaceKey high;

	friend bool operator==(const HopKey &, const HopKey &) = default;
};

HopKey hop_key(const InterfaceKey &a, const InterfaceKey &b)
{
	if (a.ia > b.ia || (a.ia == b.ia && a.id > b.id)) {
		return { b, a };
	}
	return { a, b };
}

std::size_t hash_combine(std::size_t seed, std::uint64_t value)
{
	return seed ^ (std::hash<std::uint64_t>{}(value) + 0x9e3779b97f4a7c15ULL + (seed << 6) + (seed >> 2));
}

struct InterfaceKeyHash {
	std::size_t operator()(const InterfaceKey &key) const
	{
		return hash_combine(hash_combine(0, key.ia), key.id);
	}
};

struct HopKeyHash {
	std::size_t operator()(const HopKey &key) const
	{
		const InterfaceKeyHash hash;
		return hash_combine(hash(key.low), hash(key.high));
	}
};

template <class T> using HopMap = std::unordered_map<HopKey, T, HopKeyHash>;
template <class T> using InterfaceMap = std::unordered_map<InterfaceKey, T, InterfaceKeyHash>;

// The interface at the other end of the link of every interface of the path.
InterfaceMap<InterfaceKey> collect_remote_interfaces(std::span<const scion_path_interface> interfaces)
{
	InterfaceMap<InterfaceKey> remote;
	for (std::size_t i = 0; i + 1 < interfaces.size(); i += 2) {
		const InterfaceKey from = interface_key(interfaces[i]);
		const InterfaceKey to = interface_key(interfaces[i + 1]);
		remote[from] = to;
		remote[to] = from;
	}
	return remote;
}

std::vector<scion_ia> collect_ases(std::span<const scion_path_interface> interfaces)
{
	const std::size_t ases_len = interfaces.size() / 2 + 1;
	std::vector<scion_ia> ases(ases_len);

	ases[0] = interfaces[0].ia;

	for (std::size_t i = 1; i < ases_len; i++) {
		ases[i] = interfaces[2 * i - 1].ia;
	}

	return ases;
}

// Adds a value to a map of hops: the larger one of two values for a hop is kept.
template <class T, class Less> void add_hop_value(HopMap<T> &map, const HopKey &key, const T &value, Less less)
{
	const auto it = map.find(key);
	if (it == map.end()) {
		map.emplace(key, value);
	} else if (less(it->second, value)) {
		it->second = value;
	}
}

// Collects the values of a hop (latency or bandwidth) of the AS entries: egress to sibling child, core or peer
// interfaces (intra), and local peer to remote peer interface (inter). The accessors give the maps of an AS entry.
template <class T, class Less, class Intra, class Inter>
HopMap<T> collect_hop_values(std::span<const AsEntry *const> as_entries,
	const InterfaceMap<InterfaceKey> &remote_interfaces, Less less, Intra intra, Inter inter)
{
	HopMap<T> hop_values;

	for (const AsEntry *as_entry : as_entries) {
		const InterfaceKey egress_interface = { as_entry->local, as_entry->hop_entry.hop_field.cons_egress };

		for (const auto &[id, value] : intra(*as_entry)) {
			add_hop_value(hop_values, hop_key(egress_interface, { as_entry->local, id }), value, less);
		}

		for (const auto &[id, value] : inter(*as_entry)) {
			const InterfaceKey local_interface = { as_entry->local, id };
			const auto remote = remote_interfaces.find(local_interface);

			if (remote != remote_interfaces.end()) {
				add_hop_value(hop_values, hop_key(local_interface, remote->second), value, less);
			}
		}
	}

	return hop_values;
}

std::vector<timeval> collect_latencies(std::span<const scion_path_interface> interfaces,
	std::span<const AsEntry *const> as_entries, const InterfaceMap<InterfaceKey> &remote_interfaces)
{
	const HopMap<timeval> hop_latencies = collect_hop_values<timeval>(
		as_entries, remote_interfaces, timeval_less,
		[](const AsEntry &as_entry) -> const auto & { return as_entry.extensions.static_info.latency.intra; },
		[](const AsEntry &as_entry) -> const auto & { return as_entry.extensions.static_info.latency.inter; });

	std::vector<timeval> latencies(interfaces.size() - 1);
	for (std::size_t i = 0; i < latencies.size(); i++) {
		const auto it = hop_latencies.find(hop_key(interface_key(interfaces[i]), interface_key(interfaces[i + 1])));
		latencies[i] = it != hop_latencies.end() ? it->second : kLatencyUnset;
	}

	return latencies;
}

std::vector<std::uint64_t> collect_bandwidths(std::span<const scion_path_interface> interfaces,
	std::span<const AsEntry *const> as_entries, const InterfaceMap<InterfaceKey> &remote_interfaces)
{
	const HopMap<std::uint64_t> hop_bandwidths = collect_hop_values<std::uint64_t>(
		as_entries, remote_interfaces, std::less<std::uint64_t>{},
		[](const AsEntry &as_entry) -> const auto & { return as_entry.extensions.static_info.bandwidth.intra; },
		[](const AsEntry &as_entry) -> const auto & { return as_entry.extensions.static_info.bandwidth.inter; });

	std::vector<std::uint64_t> bandwidths(interfaces.size() - 1);
	for (std::size_t i = 0; i < bandwidths.size(); i++) {
		const auto it = hop_bandwidths.find(hop_key(interface_key(interfaces[i]), interface_key(interfaces[i + 1])));
		bandwidths[i] = it != hop_bandwidths.end() ? it->second : kBandwidthUnset;
	}

	return bandwidths;
}

std::vector<GeoCoordinates> collect_geo_coordinates(
	std::span<const scion_path_interface> interfaces, std::span<const AsEntry *const> as_entries)
{
	// A later AS entry for the same interface overrides an earlier one.
	InterfaceMap<const GeoCoordinates *> iface_geos;
	for (const AsEntry *as_entry : as_entries) {
		for (const auto &[id, geo] : as_entry->extensions.static_info.geo) {
			iface_geos[{ as_entry->local, id }] = &geo;
		}
	}

	std::vector<GeoCoordinates> geos(interfaces.size());
	for (std::size_t i = 0; i < geos.size(); i++) {
		const auto it = iface_geos.find(interface_key(interfaces[i]));

		if (it != iface_geos.end()) {
			geos[i] = *it->second;
		} else {
			geos[i] = GeoCoordinates{ .latitude = NAN, .longitude = NAN, .address = std::nullopt };
		}
	}

	return geos;
}

std::vector<scion_link_type> collect_link_types(std::span<const scion_path_interface> interfaces,
	std::span<const AsEntry *const> as_entries, const InterfaceMap<InterfaceKey> &remote_interfaces)
{
	HopMap<scion_link_type> hop_link_types;

	for (const AsEntry *as_entry : as_entries) {
		for (const auto &[id, link_type] : as_entry->extensions.static_info.link_type) {
			const InterfaceKey local_interface = { as_entry->local, id };
			const auto remote = remote_interfaces.find(local_interface);

			if (remote == remote_interfaces.end()) {
				continue;
			}

			const HopKey key = hop_key(local_interface, remote->second);
			const auto previous = hop_link_types.find(key);

			if (previous != hop_link_types.end()) {
				// Handle conflicts by using link type unspecified
				if (previous->second != link_type) {
					previous->second = SCION_LINK_TYPE_UNSPECIFIED;
				}
			} else {
				hop_link_types.emplace(key, link_type);
			}
		}
	}

	std::vector<scion_link_type> link_types(interfaces.size() / 2);
	for (std::size_t i = 0; i < link_types.size(); i++) {
		const auto it = hop_link_types.find(
			hop_key(interface_key(interfaces[2 * i]), interface_key(interfaces[2 * i + 1])));
		link_types[i] = it != hop_link_types.end() ? it->second : SCION_LINK_TYPE_UNSPECIFIED;
	}

	return link_types;
}

std::vector<std::uint32_t> collect_internal_hops(
	std::span<const scion_path_interface> interfaces, std::span<const AsEntry *const> as_entries)
{
	HopMap<std::uint32_t> hop_internal_hops;

	for (const AsEntry *as_entry : as_entries) {
		const InterfaceKey egress_interface = { as_entry->local, as_entry->hop_entry.hop_field.cons_egress };

		for (const auto &[id, internal_hops] : as_entry->extensions.static_info.internal_hops) {
			add_hop_value(hop_internal_hops, hop_key(egress_interface, { as_entry->local, id }), internal_hops,
				std::less<std::uint32_t>{});
		}
	}

	std::vector<std::uint32_t> internal_hops((interfaces.size() - 2) / 2);
	for (std::size_t i = 0; i < internal_hops.size(); i++) {
		const auto it = hop_internal_hops.find(
			hop_key(interface_key(interfaces[2 * i + 1]), interface_key(interfaces[2 * i + 2])));
		internal_hops[i] = it != hop_internal_hops.end() ? it->second : kInternalHopsUnset;
	}

	return internal_hops;
}

std::vector<std::string> collect_notes(std::span<const AsEntry *const> as_entries, const std::vector<scion_ia> &ases)
{
	// The different notes of the entries of an AS, in the order of occurrence
	std::unordered_map<scion_ia, std::vector<const std::string *>> as_notes;

	for (const AsEntry *as_entry : as_entries) {
		const std::optional<std::string> &note = as_entry->extensions.static_info.note;
		if (!note.has_value()) {
			continue;
		}

		std::vector<const std::string *> &notes = as_notes[as_entry->local];

		// only add non-duplicate string
		const bool known = std::any_of(
			notes.begin(), notes.end(), [&note](const std::string *other) { return *other == *note; });
		if (!known) {
			notes.push_back(&*note);
		}
	}

	std::vector<std::string> notes(ases.size());
	for (std::size_t i = 0; i < notes.size(); i++) {
		const auto it = as_notes.find(ases[i]);
		if (it == as_notes.end()) {
			continue;
		}

		// The notes of an AS are separated by newlines
		for (const std::string *note : it->second) {
			if (notes[i].empty()) {
				notes[i] = *note;
			} else {
				notes[i] += '\n';
				notes[i] += *note;
			}
		}
	}

	return notes;
}

} // namespace

PathMetadata::PathMetadata(const PathMetadata &other)
	: ases(other.ases), interfaces(other.interfaces), mtu(other.mtu), expiry(other.expiry), latencies(other.latencies),
	  bandwidths(other.bandwidths), geo(other.geo), link_types(other.link_types), internal_hops(other.internal_hops),
	  notes(other.notes)
{
}

PathMetadata &PathMetadata::operator=(const PathMetadata &other)
{
	if (this != &other) {
		ases = other.ases;
		interfaces = other.interfaces;
		mtu = other.mtu;
		expiry = other.expiry;
		latencies = other.latencies;
		bandwidths = other.bandwidths;
		geo = other.geo;
		link_types = other.link_types;
		internal_hops = other.internal_hops;
		notes = other.notes;
		view_.reset();
	}
	return *this;
}

const scion_path_metadata *PathMetadata::c_view() const
{
	if (view_ == nullptr) {
		view_.reset(new View);

		view_->geo.reserve(geo.size());
		for (const GeoCoordinates &coordinates : geo) {
			view_->geo.push_back(scion_geo_coordinates{ .latitude = coordinates.latitude,
				.longitude = coordinates.longitude,
				.address = coordinates.address.has_value() ? const_cast<char *>(coordinates.address->c_str()) :
															 nullptr });
		}

		view_->notes.reserve(notes.size());
		for (const std::string &note : notes) {
			view_->notes.push_back(const_cast<char *>(note.c_str()));
		}

		// The C API wants mutable pointers, but the user must not modify the metadata. An empty vector is a null
		// pointer, like in csnet.
		const auto data = [](const auto &vector) {
			using Element = std::remove_const_t<std::remove_reference_t<decltype(*vector.data())>>;
			return vector.empty() ? nullptr : const_cast<Element *>(vector.data());
		};

		scion_path_metadata &meta = view_->meta;
		meta.ases = data(ases);
		meta.ases_len = ases.size();
		meta.interfaces = data(interfaces);
		meta.interfaces_len = interfaces.size();
		meta.mtu = mtu;
		meta.expiry = expiry;
		meta.latencies = data(latencies);
		meta.bandwidths = data(bandwidths);
		meta.geo = view_->geo.empty() ? nullptr : view_->geo.data();
		meta.link_types = data(link_types);
		meta.internal_hops = data(internal_hops);
		meta.notes = view_->notes.empty() ? nullptr : view_->notes.data();
	}

	return &view_->meta;
}

PathMetadata path_metadata_collect(std::span<const scion_path_interface> interfaces,
	std::span<const AsEntry *const> as_entries, std::uint32_t mtu, std::int64_t expiry)
{
	assert(interfaces.size() % 2 == 0);
	assert(!interfaces.empty());

	const InterfaceMap<InterfaceKey> remote_interfaces = collect_remote_interfaces(interfaces);

	PathMetadata path_meta;
	path_meta.expiry = expiry;
	path_meta.mtu = mtu;
	path_meta.interfaces.assign(interfaces.begin(), interfaces.end());
	path_meta.ases = collect_ases(path_meta.interfaces);
	path_meta.latencies = collect_latencies(path_meta.interfaces, as_entries, remote_interfaces);
	path_meta.bandwidths = collect_bandwidths(path_meta.interfaces, as_entries, remote_interfaces);
	path_meta.geo = collect_geo_coordinates(path_meta.interfaces, as_entries);
	path_meta.link_types = collect_link_types(path_meta.interfaces, as_entries, remote_interfaces);
	path_meta.internal_hops = collect_internal_hops(path_meta.interfaces, as_entries);
	path_meta.notes = collect_notes(as_entries, path_meta.ases);

	return path_meta;
}

void path_metadata_print(const PathMetadata *path_meta)
{
	if (path_meta == nullptr) {
		(void)printf("No metadata available\n");
		return;
	}

	const std::size_t interfaces_len = path_meta->interfaces.size();
	const std::size_t ases_len = path_meta->ases.size();
	// The numbers of entries of the arrays of metadata that was collected
	const std::size_t hops_len = interfaces_len > 0 ? interfaces_len - 1 : 0;

	(void)printf("ASes:\n");
	for (std::size_t i = 0; i < ases_len; i++) {
		scion_ia_print(path_meta->ases[i]);
		(void)printf(", ");
	}
	(void)printf("\n");

	(void)printf("Interfaces:\n");
	for (std::size_t i = 0; i < interfaces_len; i++) {
		(void)printf("%" PRIu64 ", ", static_cast<std::uint64_t>(path_meta->interfaces[i].id));
	}
	(void)printf("\n");

	(void)printf("MTU: %" PRIu32 "\n", path_meta->mtu);

	const time_t expiry = static_cast<time_t>(path_meta->expiry);
	tm tm_info{};
	char expiry_str[20];
	if (localtime_r(&expiry, &tm_info) != nullptr
		&& strftime(expiry_str, sizeof(expiry_str), "%Y-%m-%d %H:%M:%S", &tm_info) != 0) {
		(void)printf("Expiry: %s\n", expiry_str);
	}

	(void)printf("Latencies:\n");
	for (std::size_t i = 0; i < std::min(hops_len, path_meta->latencies.size()); i++) {
		const timeval latency = path_meta->latencies[i];

		(void)printf(" %" PRIu64 " > %" PRIu64 ": ", static_cast<std::uint64_t>(path_meta->interfaces[i].id),
			static_cast<std::uint64_t>(path_meta->interfaces[i + 1].id));
		if (SCION_PATH_METADATA_LATENCY_IS_UNSET(latency)) {
			(void)printf("unknown");
		} else {
			(void)printf("%ld ms", static_cast<long>(latency.tv_sec * 1000 + latency.tv_usec / 1000));
		}
		(void)printf("\n");
	}

	(void)printf("Bandwidths:\n");
	for (std::size_t i = 0; i < std::min(hops_len, path_meta->bandwidths.size()); i++) {
		const std::uint64_t bandwidth = path_meta->bandwidths[i];

		(void)printf(" %" PRIu64 " > %" PRIu64 ": ", static_cast<std::uint64_t>(path_meta->interfaces[i].id),
			static_cast<std::uint64_t>(path_meta->interfaces[i + 1].id));
		if (SCION_PATH_METADATA_BANDWIDTH_IS_UNSET(bandwidth)) {
			(void)printf("unknown");
		} else {
			(void)printf("%" PRIu64 " kbit/s", bandwidth);
		}
		(void)printf("\n");
	}

	(void)printf("Geo:\n");
	for (std::size_t i = 0; i < std::min(interfaces_len, path_meta->geo.size()); i++) {
		const GeoCoordinates &geo = path_meta->geo[i];

		(void)printf(" %zu: ", i);
		if (std::isnan(geo.latitude) && std::isnan(geo.longitude) && !geo.address.has_value()) {
			(void)printf("unknown");
		} else {
			(void)printf("%.5f,%.5f", static_cast<double>(geo.latitude), static_cast<double>(geo.longitude));
			if (geo.address.has_value()) {
				(void)printf(" (%s)", geo.address->c_str());
			}
		}
		(void)printf("\n");
	}

	(void)printf("Link Types:\n");
	for (std::size_t i = 0; i < std::min(interfaces_len / 2, path_meta->link_types.size()); i++) {
		const scion_link_type link_type = path_meta->link_types[i];

		(void)printf(" %zu > %zu: ", 2 * i, 2 * i + 1);
		switch (link_type) {
		case SCION_LINK_TYPE_UNSPECIFIED:
			(void)printf("unknown");
			break;
		case SCION_LINK_TYPE_DIRECT:
			(void)printf("direct");
			break;
		case SCION_LINK_TYPE_MULTI_HOP:
			(void)printf("multihop");
			break;
		case SCION_LINK_TYPE_OPEN_NET:
			(void)printf("opennet");
			break;
		}
		(void)printf("\n");
	}

	(void)printf("Internal Hops:\n");
	for (std::size_t i = 0;
		i < std::min(interfaces_len > 1 ? (interfaces_len - 2) / 2 : 0, path_meta->internal_hops.size()); i++) {
		const std::uint32_t internal_hops = path_meta->internal_hops[i];

		(void)printf(" ");
		scion_ia_print(path_meta->interfaces[2 * i].ia);
		(void)printf(": ");

		if (SCION_PATH_METADATA_INTERNAL_HOPS_IS_UNSET(internal_hops)) {
			(void)printf("unknown");
		} else {
			(void)printf("%" PRIu32, internal_hops);
		}

		(void)printf("\n");
	}

	(void)printf("Notes:\n");
	for (std::size_t i = 0; i < std::min(ases_len, path_meta->notes.size()); i++) {
		const std::string &note = path_meta->notes[i];

		if (!note.empty()) {
			(void)printf(" ");
			scion_ia_print(path_meta->ases[i]);
			(void)printf(": ");

			(void)printf("\"%s\"", note.c_str());

			(void)printf("\n");
		}
	}
}

} // namespace scion
