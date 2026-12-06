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

#include "control_plane/network_trcs.hpp"

#include <algorithm>
#include <cassert>
#include <cstdio>
#include <cstring>
#include <dirent.h>
#include <mbedtls/pem.h>
#include <memory>
#include <new>
#include <string>
#include <string_view>

#include "control_plane/control_plane.hpp"
#include "control_plane/network.hpp"

namespace scion {

namespace {

constexpr std::string_view kTrcFileExtension = ".trc";
constexpr const char kPemTrcHeader[] = "-----BEGIN TRC-----";
constexpr const char kPemTrcFooter[] = "-----END TRC-----";

// Reads a file into a buffer, which ends with a 0 byte after the content of the file, so it can be read as a string
Result<std::vector<std::uint8_t>> read_file(const std::string &path)
{
	std::unique_ptr<FILE, int (*)(FILE *)> file(std::fopen(path.c_str(), "rb"), &std::fclose);
	if (file == nullptr) {
		return fail(SCION_ERR_FILE_NOT_FOUND);
	}

	long size;
	if (std::fseek(file.get(), 0, SEEK_END) != 0 || (size = std::ftell(file.get())) < 0
		|| std::fseek(file.get(), 0, SEEK_SET) != 0) {
		return fail(SCION_ERR_FILE_NOT_FOUND);
	}

	std::vector<std::uint8_t> buf(static_cast<std::size_t>(size) + 1);
	const std::size_t len = std::fread(buf.data(), 1, static_cast<std::size_t>(size), file.get());
	if (len != static_cast<std::size_t>(size)) {
		return fail(SCION_ERR_FILE_NOT_FOUND);
	}
	buf[len] = 0;
	return buf;
}

// Parses a TRC in PEM or DER encoding. The buffer of a PEM TRC ends with a 0 byte.
Result<pki::Trc> parse_trc_file(std::span<const std::uint8_t> buf)
{
	const std::size_t header_len = std::strlen(kPemTrcHeader);
	if (buf.size() < header_len || std::memcmp(buf.data(), kPemTrcHeader, header_len) != 0) {
		return pki::trc_parse(buf);
	}

	mbedtls_pem_context pem;
	mbedtls_pem_init(&pem);
	std::size_t pem_len;
	Result<pki::Trc> trc = fail(SCION_ERR_TRC_INVALID);
	const int ret = mbedtls_pem_read_buffer(&pem, kPemTrcHeader, kPemTrcFooter, buf.data(), nullptr, 0, &pem_len);
	if (ret == 0) {
		std::size_t der_len;
		const unsigned char *der = mbedtls_pem_get_buffer(&pem, &der_len);
		trc = pki::trc_parse({ der, der_len });
	} else if (ret == MBEDTLS_ERR_PEM_ALLOC_FAILED) {
		trc = fail(SCION_ERR_MEM_ALLOC_FAIL);
	}
	mbedtls_pem_free(&pem);

	return trc;
}

pki::Trc *find_trc(TrcStore &store, Isd isd, std::uint64_t base, std::uint64_t serial)
{
	for (pki::Trc &trc : store.trcs) {
		if (trc.isd == isd && trc.base == base && trc.serial == serial) {
			return &trc;
		}
	}
	return nullptr;
}

Error load_trc_file(struct ::scion_network &net, const std::string &path)
{
	auto buf = read_file(path);
	if (!buf) {
		return buf.error();
	}

	// The buffer ends with a 0 byte, which is not part of the TRC
	auto trc = parse_trc_file({ buf->data(), buf->size() - 1 });
	if (!trc) {
		return trc.error();
	}

	// A TRC that is not valid yet cannot have signed anything
	if (std::time(nullptr) < trc->not_before) {
		return kOk;
	}

	if (net.trcs == nullptr) {
		net.trcs.reset(new (std::nothrow) TrcStore);
		if (net.trcs == nullptr) {
			return SCION_ERR_MEM_ALLOC_FAIL;
		}
		net.trcs->trcs.push_back(std::move(*trc));
		return kOk;
	}

	// A TRC that the network has is not loaded again
	const std::lock_guard<std::mutex> guard(net.trcs->lock);
	if (find_trc(*net.trcs, trc->isd, trc->base, trc->serial) == nullptr) {
		net.trcs->trcs.push_back(std::move(*trc));
	}
	return kOk;
}

bool has_extension(std::string_view name, std::string_view extension)
{
	return name.size() > extension.size() && name.ends_with(extension);
}

// The TRC of an ISD with the highest base number, and of those the one with the highest serial number
pki::Trc *find_latest_trc(TrcStore &store, Isd isd)
{
	pki::Trc *latest = nullptr;
	for (pki::Trc &trc : store.trcs) {
		if (trc.isd == isd
			&& (latest == nullptr || trc.base > latest->base
				|| (trc.base == latest->base && trc.serial > latest->serial))) {
			latest = &trc;
		}
	}
	return latest;
}

// Verifies a chain against the active TRCs of a store. Must be called with the lock of the store held.
Error verify_chain(TrcStore &store, const pki::CertChain &chain, std::time_t now)
{
	const pki::Trc *latest = find_latest_trc(store, ia_get_isd(chain.ia));
	if (latest == nullptr || now < latest->not_before || now > latest->not_after) {
		return SCION_ERR_CERT_CHAIN_UNVERIFIED;
	}

	const Error err = pki::cert_chain_verify(chain, *latest, now);
	if (err != SCION_ERR_CERT_CHAIN_UNVERIFIED) {
		return err;
	}

	// In the grace period of a TRC, the chains that the TRC before it verifies are still valid
	const bool in_grace_period = latest->base != latest->serial
								 && now <= latest->not_before + static_cast<std::time_t>(latest->grace_period);
	const pki::Trc *previous = nullptr;
	if (in_grace_period) {
		previous = find_trc(store, latest->isd, latest->base, latest->serial - 1);
	}
	if (previous == nullptr) {
		return err;
	}

	return pki::cert_chain_verify(chain, *previous, now);
}

// Adds a TRC to a store if it is an update of a TRC of the store. Must be called with the lock of the store held.
Error add_trc_update(TrcStore &store, pki::Trc &&trc)
{
	// Another thread may have added the TRC in the meantime
	if (find_trc(store, trc.isd, trc.base, trc.serial) != nullptr) {
		return kOk;
	}

	const pki::Trc *predecessor = find_trc(store, trc.isd, trc.base, trc.serial - 1);
	const Error err = predecessor == nullptr ? SCION_ERR_TRC_INVALID : pki::trc_verify_update(trc, *predecessor);
	if (err == kOk) {
		store.trcs.push_back(std::move(trc));
	}
	return err;
}

} // namespace

bool network_has_trcs(const struct ::scion_network &net)
{
	return net.trcs != nullptr;
}

Error network_verify_chain(const struct ::scion_network &net, const pki::CertChain &chain, std::time_t now)
{
	TrcStore *store = net.trcs.get();
	if (store == nullptr) {
		return SCION_ERR_CERT_CHAIN_UNVERIFIED;
	}

	const std::lock_guard<std::mutex> guard(store->lock);
	return verify_chain(*store, chain, now);
}

Error network_verify_requested_chain(const struct ::scion_network &net, const pki::CertChain &chain, scion_ia ia,
	std::span<const std::uint8_t> subject_key_id, std::time_t now)
{
	// Whether the chain is of the AS and has the subject key ID that the request asked for
	const std::span<const std::uint8_t> key_id = chain.subject_key_id();
	if (chain.ia != ia || key_id.size() != subject_key_id.size()
		|| !std::equal(key_id.begin(), key_id.end(), subject_key_id.begin())) {
		return SCION_ERR_CERT_CHAIN_UNVERIFIED;
	}

	return network_verify_chain(net, chain, now);
}

Error network_update_trcs(const struct ::scion_network &net, Isd isd, std::uint64_t base, std::uint64_t serial, std::time_t now)
{
	TrcStore *store = net.trcs.get();
	if (store == nullptr) {
		return SCION_ERR_TRC_INVALID;
	}

	bool has_latest;
	std::uint64_t latest_base = 0;
	std::uint64_t latest_serial = 0;
	{
		const std::lock_guard<std::mutex> guard(store->lock);
		const pki::Trc *latest = find_latest_trc(*store, isd);
		has_latest = latest != nullptr;
		if (has_latest) {
			latest_base = latest->base;
			latest_serial = latest->serial;
		}
	}

	// A new base TRC resets the trust in an ISD, it is not an update of the TRCs that the network has
	if (!has_latest || base != latest_base) {
		return SCION_ERR_TRC_INVALID;
	}

	for (std::uint64_t next_serial = latest_serial + 1; next_serial <= serial; next_serial++) {
		// The store is not locked while the TRC is fetched, the TRC is verified with the store locked
		auto trc = fetch_trc(net, isd, base, next_serial);
		if (!trc) {
			return trc.error();
		}

		if (trc->isd != isd || trc->base != base || trc->serial != next_serial) {
			return SCION_ERR_TRC_INVALID;
		}

		// A TRC that is not valid yet cannot have signed anything
		if (now < trc->not_before) {
			return SCION_ERR_TRC_INVALID;
		}

		const std::lock_guard<std::mutex> guard(store->lock);
		const Error err = add_trc_update(*store, std::move(*trc));
		if (err != kOk) {
			return err;
		}
	}

	return kOk;
}

Error network_load_trcs(struct ::scion_network &net, const char *dir)
{
	assert(dir);

	std::unique_ptr<DIR, int (*)(DIR *)> entries(opendir(dir), &closedir);
	if (entries == nullptr) {
		return SCION_ERR_FILE_NOT_FOUND;
	}

	const dirent *entry;
	while ((entry = readdir(entries.get())) != nullptr) {
		if (!has_extension(entry->d_name, kTrcFileExtension)) {
			continue;
		}

		const int ret = load_trc_file(net, std::string(dir) + "/" + entry->d_name);
		if (ret != 0) {
			return ret;
		}
	}

	return kOk;
}

} // namespace scion

extern "C" {

int scion_network_load_trcs(struct scion_network *net, const char *dir)
{
	assert(net);

	return scion::network_load_trcs(*net, dir);
}

} // extern "C"
