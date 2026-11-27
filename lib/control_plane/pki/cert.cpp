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

#include "control_plane/pki/cert.hpp"

#include <array>
#include <cstring>
#include <string_view>
#include <mbedtls/asn1.h>
#include <mbedtls/build_info.h>

namespace scion::pki {

namespace {

// The OIDs of SCION, see https://docs.scion.org/en/latest/cryptography/certificates.html
constexpr char kOidScionIa[] = "\x2b\x06\x01\x04\x01\x83\xb0\x1c\x01\x02\x01";
constexpr char kOidScionKpSensitive[] = "\x2b\x06\x01\x04\x01\x83\xb0\x1c\x01\x03\x01";
constexpr char kOidScionKpRegular[] = "\x2b\x06\x01\x04\x01\x83\xb0\x1c\x01\x03\x02";
constexpr char kOidScionKpRoot[] = "\x2b\x06\x01\x04\x01\x83\xb0\x1c\x01\x03\x03";

// The extensions of a certificate that mbedTLS does not expose
struct Extensions {
	bool has_basic_constraints = false;
	bool basic_constraints_critical = false;
	bool is_ca = false;
	// The path length constraint, -1 if there is none
	int path_len = -1;
	bool subject_key_id_critical = false;
	bool authority_key_id_critical = false;
};

// The number of days since 1970-01-01 of a date, see https://howardhinnant.github.io/date_algorithms.html
std::int64_t days_from_civil(std::int64_t year, std::int64_t month, std::int64_t day)
{
	year -= month <= 2 ? 1 : 0;
	const std::int64_t era = (year >= 0 ? year : year - 399) / 400;
	const std::int64_t year_of_era = year - era * 400;
	const std::int64_t day_of_year = (153 * (month > 2 ? month - 3 : month + 9) + 2) / 5 + day - 1;
	const std::int64_t day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
	return era * 146097 + day_of_era - 719468;
}

template <std::size_t N>
bool has_ext_key_usage(const mbedtls_x509_crt &crt, const char (&oid)[N])
{
	for (const mbedtls_x509_sequence *cur = &crt.ext_key_usage; cur != nullptr && cur->buf.p != nullptr;
		 cur = cur->next) {
		if (oid_equal(oid, cur->buf)) {
			return true;
		}
	}
	return false;
}

// Whether a certificate has a key usage extension that allows the usage
bool has_key_usage(const mbedtls_x509_crt &crt, unsigned int usage)
{
	return mbedtls_x509_crt_has_ext_type(&crt, MBEDTLS_X509_EXT_KEY_USAGE)
		   && mbedtls_x509_crt_check_key_usage(&crt, usage) == 0;
}

bool parse_basic_constraints(unsigned char *p, const unsigned char *end, Extensions &ext)
{
	std::size_t len;
	if (mbedtls_asn1_get_tag(&p, end, &len, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE) != 0) {
		return false;
	}
	end = p + len;

	int is_ca = 0;
	const int ret = mbedtls_asn1_get_bool(&p, end, &is_ca);
	if (ret != 0 && ret != MBEDTLS_ERR_ASN1_UNEXPECTED_TAG) {
		return false;
	}
	ext.is_ca = is_ca != 0;

	if (p < end) {
		if (mbedtls_asn1_get_int(&p, end, &ext.path_len) != 0 || ext.path_len < 0) {
			return false;
		}
	}

	return p == end;
}

// Reads the extensions of a certificate that mbedTLS does not expose
bool parse_extensions(const mbedtls_x509_crt &crt, Extensions &ext)
{
	ext = Extensions{};

	if (crt.v3_ext.p == nullptr) {
		return true;
	}

	// Extensions ::= SEQUENCE SIZE (1..MAX) OF Extension
	unsigned char *p = crt.v3_ext.p;
	const unsigned char *end = p + crt.v3_ext.len;
	std::size_t len;
	if (mbedtls_asn1_get_tag(&p, end, &len, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE) != 0) {
		return false;
	}
	end = p + len;

	while (p < end) {
		// Extension ::= SEQUENCE { extnID OBJECT IDENTIFIER, critical BOOLEAN DEFAULT FALSE, extnValue OCTET STRING }
		if (mbedtls_asn1_get_tag(&p, end, &len, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE) != 0) {
			return false;
		}
		const unsigned char *ext_end = p + len;

		mbedtls_x509_buf oid{};
		oid.tag = MBEDTLS_ASN1_OID;
		if (mbedtls_asn1_get_tag(&p, ext_end, &oid.len, MBEDTLS_ASN1_OID) != 0) {
			return false;
		}
		oid.p = p;
		p += oid.len;

		int critical = 0;
		const int ret = mbedtls_asn1_get_bool(&p, ext_end, &critical);
		if (ret != 0 && ret != MBEDTLS_ERR_ASN1_UNEXPECTED_TAG) {
			return false;
		}

		if (mbedtls_asn1_get_tag(&p, ext_end, &len, MBEDTLS_ASN1_OCTET_STRING) != 0 || p + len != ext_end) {
			return false;
		}

		if (oid_equal(MBEDTLS_OID_BASIC_CONSTRAINTS, oid)) {
			ext.has_basic_constraints = true;
			ext.basic_constraints_critical = critical != 0;
			if (!parse_basic_constraints(p, ext_end, ext)) {
				return false;
			}
		} else if (oid_equal(MBEDTLS_OID_SUBJECT_KEY_IDENTIFIER, oid)) {
			ext.subject_key_id_critical = critical != 0;
		} else if (oid_equal(MBEDTLS_OID_AUTHORITY_KEY_IDENTIFIER, oid)) {
			ext.authority_key_id_critical = critical != 0;
		}

		p = const_cast<unsigned char *>(ext_end);
	}

	return true;
}

bool has_ia(const mbedtls_x509_name *name)
{
	bool found;
	scion_ia ia;
	return cert_find_ia(name, found, ia) && found;
}

bool has_valid_or_no_ia(const mbedtls_x509_name *name)
{
	bool found;
	scion_ia ia;
	return cert_find_ia(name, found, ia);
}

bool is_scion_signature_algorithm(const mbedtls_x509_buf &sig_oid)
{
	return oid_equal(MBEDTLS_OID_ECDSA_SHA256, sig_oid) || oid_equal(MBEDTLS_OID_ECDSA_SHA384, sig_oid)
		   || oid_equal(MBEDTLS_OID_ECDSA_SHA512, sig_oid);
}

// Whether the authority key ID is absent or the same as the subject key ID, as in a self-signed certificate
bool has_own_or_no_authority_key_id(const mbedtls_x509_crt &crt)
{
	const mbedtls_x509_buf &authority = crt.authority_key_id.keyIdentifier;
	return authority.len == 0
		   || (authority.len == crt.subject_key_id.len
			   && std::memcmp(authority.p, crt.subject_key_id.p, authority.len) == 0);
}

// The rules for all certificates
bool is_valid_general(const mbedtls_x509_crt &crt, const Extensions &ext)
{
	return crt.version == 3 && crt.serial.len > 0 && is_scion_signature_algorithm(crt.sig_oid)
		   && crt.subject_key_id.len > 0 && !ext.subject_key_id_critical && !ext.authority_key_id_critical;
}

// The rules for root and CA certificates
bool is_valid_ca_common(const mbedtls_x509_crt &crt, const Extensions &ext, int path_len)
{
	return has_key_usage(crt, MBEDTLS_X509_KU_KEY_CERT_SIGN) && !has_key_usage(crt, MBEDTLS_X509_KU_DIGITAL_SIGNATURE)
		   && !has_ext_key_usage(crt, MBEDTLS_OID_CLIENT_AUTH) && !has_ext_key_usage(crt, MBEDTLS_OID_SERVER_AUTH)
		   && ext.has_basic_constraints && ext.basic_constraints_critical && ext.is_ca && ext.path_len == path_len
		   && has_ia(&crt.subject) && has_ia(&crt.issuer);
}

// The rules for sensitive and regular voting certificates
bool is_valid_voting_common(const mbedtls_x509_crt &crt, const Extensions &ext)
{
	return has_own_or_no_authority_key_id(crt) && !has_key_usage(crt, MBEDTLS_X509_KU_KEY_CERT_SIGN)
		   && !has_key_usage(crt, MBEDTLS_X509_KU_DIGITAL_SIGNATURE)
		   && has_ext_key_usage(crt, MBEDTLS_OID_TIME_STAMPING) && !has_ext_key_usage(crt, MBEDTLS_OID_CLIENT_AUTH)
		   && !has_ext_key_usage(crt, MBEDTLS_OID_SERVER_AUTH) && !(ext.has_basic_constraints && ext.is_ca)
		   && has_valid_or_no_ia(&crt.subject) && has_valid_or_no_ia(&crt.issuer);
}

bool is_valid(const mbedtls_x509_crt &crt, CertType type, const Extensions &ext)
{
	if (!is_valid_general(crt, ext)) {
		return false;
	}

	switch (type) {
	case CertType::Sensitive:
		return is_valid_voting_common(crt, ext) && !has_ext_key_usage(crt, kOidScionKpRegular);
	case CertType::Regular:
		return is_valid_voting_common(crt, ext) && !has_ext_key_usage(crt, kOidScionKpSensitive);
	case CertType::Root:
		return is_valid_ca_common(crt, ext, 1) && has_own_or_no_authority_key_id(crt);
	case CertType::Ca:
		return is_valid_ca_common(crt, ext, 0) && crt.authority_key_id.keyIdentifier.len > 0;
	case CertType::As:
		return has_key_usage(crt, MBEDTLS_X509_KU_DIGITAL_SIGNATURE)
			   && !has_key_usage(crt, MBEDTLS_X509_KU_KEY_CERT_SIGN) && !(ext.has_basic_constraints && ext.is_ca)
			   && has_ia(&crt.subject) && has_ia(&crt.issuer) && crt.authority_key_id.keyIdentifier.len > 0
			   && has_ext_key_usage(crt, MBEDTLS_OID_TIME_STAMPING);
	default:
		return false;
	}
}

} // namespace

Error cert_init() noexcept
{
	return psa_crypto_init() == PSA_SUCCESS ? kOk : SCION_ERR_MEM_ALLOC_FAIL;
}

std::time_t cert_time(const mbedtls_x509_time &t) noexcept
{
	return static_cast<std::time_t>(
		days_from_civil(t.year, t.mon, t.day) * 86400 + std::int64_t{ t.hour } * 3600 + t.min * 60 + t.sec);
}

bool cert_covers(const mbedtls_x509_crt &crt, std::time_t not_before, std::time_t not_after) noexcept
{
	return cert_time(crt.valid_from) <= not_before && not_after <= cert_time(crt.valid_to);
}

bool cert_find_ia(const mbedtls_x509_name *name, bool &found, scion_ia &ia) noexcept
{
	found = false;

	for (const mbedtls_x509_name *cur = name; cur != nullptr; cur = cur->next) {
		if (cur->oid.p == nullptr || !oid_equal(kOidScionIa, cur->oid)) {
			continue;
		}

		const std::string_view value(reinterpret_cast<const char *>(cur->val.p), cur->val.len);
		auto parsed = ia_parse(value);
		if (!parsed || ia_is_wildcard(*parsed) || ia_to_string(*parsed) != value) {
			return false;
		}
		ia = *parsed;

		found = true;
		return true;
	}

	return true;
}

CertType cert_classify(const mbedtls_x509_crt &crt) noexcept
{
	CertType type;
	if (has_ext_key_usage(crt, kOidScionKpSensitive)) {
		type = CertType::Sensitive;
	} else if (has_ext_key_usage(crt, kOidScionKpRegular)) {
		type = CertType::Regular;
	} else if (has_ext_key_usage(crt, kOidScionKpRoot)) {
		type = CertType::Root;
	} else if (has_key_usage(crt, MBEDTLS_X509_KU_KEY_CERT_SIGN)) {
		type = CertType::Ca;
	} else if (has_key_usage(crt, MBEDTLS_X509_KU_DIGITAL_SIGNATURE)) {
		type = CertType::As;
	} else {
		return CertType::Invalid;
	}

	Extensions ext;
	if (!parse_extensions(crt, ext) || !is_valid(crt, type, ext)) {
		return CertType::Invalid;
	}

	return type;
}

Error cert_error(int ret, Error invalid) noexcept
{
	return ret == MBEDTLS_ERR_X509_ALLOC_FAILED ? SCION_ERR_MEM_ALLOC_FAIL : invalid;
}

Error cert_verify_signature(const mbedtls_x509_crt &crt, psa_algorithm_t hash_alg, mbedtls_md_type_t md_type,
	std::span<const iovec> parts, std::span<const std::uint8_t> signature) noexcept
{
	// mbedTLS takes the key as mutable, although verifying with it does not change it
	auto *key = const_cast<mbedtls_pk_context *>(&crt.pk);

	// The signatures of the control plane are ECDSA signatures, the key must not be used for another algorithm
#if MBEDTLS_VERSION_MAJOR >= 4
	const bool is_ecdsa_key = mbedtls_pk_can_do_psa(key, PSA_ALG_ECDSA(hash_alg), PSA_KEY_USAGE_VERIFY_HASH) != 0;
#else
	const bool is_ecdsa_key = mbedtls_pk_can_do(key, MBEDTLS_PK_ECKEY) != 0;
#endif
	if (!is_ecdsa_key) {
		return SCION_ERR_SIGNATURE_INVALID;
	}

	std::array<std::uint8_t, PSA_HASH_MAX_SIZE> hash;
	std::size_t hash_len;
	psa_hash_operation_t operation = PSA_HASH_OPERATION_INIT;
	psa_status_t status = psa_hash_setup(&operation, hash_alg);
	for (std::size_t i = 0; i < parts.size() && status == PSA_SUCCESS; i++) {
		status = psa_hash_update(&operation, static_cast<const std::uint8_t *>(parts[i].iov_base), parts[i].iov_len);
	}
	if (status == PSA_SUCCESS) {
		status = psa_hash_finish(&operation, hash.data(), hash.size(), &hash_len);
	}
	if (status != PSA_SUCCESS) {
		(void)psa_hash_abort(&operation);
		return SCION_ERR_MEM_ALLOC_FAIL;
	}

	if (mbedtls_pk_verify(key, md_type, hash.data(), hash_len, signature.data(), signature.size()) != 0) {
		return SCION_ERR_SIGNATURE_INVALID;
	}

	return kOk;
}

} // namespace scion::pki
