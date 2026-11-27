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

#include "control_plane/pki/trc.hpp"

#include <array>
#include <cstring>
#include <mbedtls/asn1.h>
#include <optional>

namespace scion::pki {

namespace {

// The OIDs of the content types of CMS, see RFC 5652
constexpr char kOidCmsData[] = "\x2a\x86\x48\x86\xf7\x0d\x01\x07\x01";
constexpr char kOidCmsSignedData[] = "\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02";
// The OID of the message digest attribute of a CMS signer info, see RFC 5652
constexpr char kOidPkcs9MessageDigest[] = MBEDTLS_OID_PKCS9 "\x04";

constexpr int kSequence = MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE;
constexpr int kSet = MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SET;
constexpr int kExplicit0 = MBEDTLS_ASN1_CONTEXT_SPECIFIC | MBEDTLS_ASN1_CONSTRUCTED;

// Reads a GeneralizedTime of the form YYYYMMDDHHMMSSZ, the only form that DER allows
bool get_generalized_time(unsigned char **p, const unsigned char *end, std::time_t &time)
{
	std::size_t len;
	if (mbedtls_asn1_get_tag(p, end, &len, MBEDTLS_ASN1_GENERALIZED_TIME) != 0 || len != 15 || (*p)[14] != 'Z') {
		return false;
	}

	std::array<int, 6> fields{};
	constexpr std::array<std::size_t, 6> kWidths = { 4, 2, 2, 2, 2, 2 };
	const unsigned char *c = *p;
	for (std::size_t i = 0; i < fields.size(); i++) {
		for (std::size_t j = 0; j < kWidths[i]; j++, c++) {
			if (*c < '0' || *c > '9') {
				return false;
			}
			fields[i] = fields[i] * 10 + (*c - '0');
		}
	}

	if (fields[1] < 1 || fields[1] > 12 || fields[2] < 1 || fields[2] > 31 || fields[3] > 23 || fields[4] > 59
		|| fields[5] > 59) {
		return false;
	}

	mbedtls_x509_time t{};
	t.year = fields[0];
	t.mon = fields[1];
	t.day = fields[2];
	t.hour = fields[3];
	t.min = fields[4];
	t.sec = fields[5];
	time = cert_time(t);
	*p += len;
	return true;
}

// Skips an element of any type
bool skip(unsigned char **p, const unsigned char *end)
{
	if (end - *p < 1) {
		return false;
	}
	(*p)++;

	std::size_t len;
	if (mbedtls_asn1_get_len(p, end, &len) != 0) {
		return false;
	}
	*p += len;
	return true;
}

// Parses a sequence of certificates into a chain, in their order
Error parse_certificates(unsigned char *p, const unsigned char *end, Certs &certs)
{
	while (p < end) {
		// The certificate with its tag and length
		const unsigned char *start = p;
		if (!skip(&p, end)) {
			return SCION_ERR_TRC_INVALID;
		}

		const int ret = certs.parse_der({ start, static_cast<std::size_t>(p - start) });
		if (ret != 0) {
			return cert_error(ret, SCION_ERR_TRC_INVALID);
		}
	}

	return kOk;
}

bool equal_bufs(const mbedtls_x509_buf &a, const mbedtls_x509_buf &b)
{
	return a.len == b.len && std::memcmp(a.p, b.p, a.len) == 0;
}

// The certificate of a chain at an index, nullptr if the chain is shorter
const mbedtls_x509_crt *cert_at(const mbedtls_x509_crt *certs, std::size_t index)
{
	const mbedtls_x509_crt *crt = certs;
	for (std::size_t i = 0; i < index && crt != nullptr; i++) {
		crt = crt->next;
	}
	return crt;
}

// Reads the certificates of a TRC, keeps its root certificates and checks the rules for the certificates of a TRC
Error parse_trc_certificates(unsigned char *p, const unsigned char *end, Trc &trc)
{
	Certs certs;
	Error err = parse_certificates(p, end, certs);
	if (err != kOk) {
		return err;
	}

	std::size_t num_sensitive = 0;
	std::size_t num_regular = 0;
	for (const mbedtls_x509_crt *crt = certs.get(); crt != nullptr && crt->raw.p != nullptr; crt = crt->next) {
		// The certificates are for the ISD of the TRC and are valid for as long as the TRC
		bool found;
		scion_ia ia;
		if (!cert_find_ia(&crt->subject, found, ia) || (found && ia_get_isd(ia) != trc.isd)
			|| !cert_covers(*crt, trc.not_before, trc.not_after)) {
			return SCION_ERR_TRC_INVALID;
		}

		const CertType type = cert_classify(*crt);
		if (type == CertType::Sensitive) {
			num_sensitive++;
		} else if (type == CertType::Regular) {
			num_regular++;
		} else if (type != CertType::Root) {
			return SCION_ERR_TRC_INVALID;
		}

		// A certificate is identified by its issuer and serial number, and among the certificates of its type by its
		// subject
		for (const mbedtls_x509_crt *other = crt->next; other != nullptr; other = other->next) {
			if ((equal_bufs(crt->issuer_raw, other->issuer_raw) && equal_bufs(crt->serial, other->serial))
				|| (equal_bufs(crt->subject_raw, other->subject_raw) && cert_classify(*other) == type)) {
				return SCION_ERR_TRC_INVALID;
			}
		}

		if (type == CertType::Root) {
			const int ret = trc.roots.parse_der({ crt->raw.p, crt->raw.len });
			if (ret != 0) {
				return cert_error(ret, SCION_ERR_TRC_INVALID);
			}
		}
	}

	if (num_sensitive < trc.quorum || num_regular < trc.quorum) {
		return SCION_ERR_TRC_INVALID;
	}

	return kOk;
}

// The parts of a TRC that a TRC update is verified with, which point into the encoding of the TRC
struct TrcContents {
	// The payload, which the signatures of the TRC sign
	std::span<unsigned char> payload;
	// The content of the votes, a sequence of integers
	std::span<unsigned char> votes;
	// The core ASes and the authoritative ASes, with their tags and lengths
	std::span<const unsigned char> core_ases;
	std::span<const unsigned char> authoritative_ases;
	// The content of the certificates, a sequence of certificates
	std::span<unsigned char> certs;
	// The content of the signer infos, a set of signer infos
	std::span<unsigned char> signer_infos;
};

bool equal_spans(std::span<const unsigned char> a, std::span<const unsigned char> b)
{
	return a.size() == b.size() && (a.empty() || std::memcmp(a.data(), b.data(), a.size()) == 0);
}

// Reads the payload of a TRC, see https://docs.scion.org/en/latest/cryptography/trc.html#trc-format
Error parse_trc_payload(unsigned char *p, const unsigned char *end, Trc &trc, TrcContents &contents)
{
	std::size_t len;
	int version;
	if (mbedtls_asn1_get_tag(&p, end, &len, kSequence) != 0 || p + len != end
		|| mbedtls_asn1_get_int(&p, end, &version) != 0 || version != 0) {
		return SCION_ERR_TRC_INVALID;
	}

	// iD ::= SEQUENCE { iSD INTEGER, serialNumber INTEGER, baseNumber INTEGER }
	int isd;
	int serial;
	int base;
	if (mbedtls_asn1_get_tag(&p, end, &len, kSequence) != 0 || mbedtls_asn1_get_int(&p, end, &isd) != 0
		|| mbedtls_asn1_get_int(&p, end, &serial) != 0 || mbedtls_asn1_get_int(&p, end, &base) != 0 || isd < 1
		|| isd > UINT16_MAX || base < 1 || serial < base) {
		return SCION_ERR_TRC_INVALID;
	}
	trc.isd = static_cast<Isd>(isd);
	trc.serial = static_cast<std::uint64_t>(serial);
	trc.base = static_cast<std::uint64_t>(base);

	// validity ::= SEQUENCE { notBefore GeneralizedTime, notAfter GeneralizedTime }
	if (mbedtls_asn1_get_tag(&p, end, &len, kSequence) != 0 || !get_generalized_time(&p, end, trc.not_before)
		|| !get_generalized_time(&p, end, trc.not_after) || trc.not_after <= trc.not_before) {
		return SCION_ERR_TRC_INVALID;
	}

	int grace_period;
	int no_trust_reset;
	if (mbedtls_asn1_get_int(&p, end, &grace_period) != 0 || grace_period < 0
		|| mbedtls_asn1_get_bool(&p, end, &no_trust_reset) != 0) {
		return SCION_ERR_TRC_INVALID;
	}
	trc.grace_period = static_cast<std::uint32_t>(grace_period);
	trc.no_trust_reset = no_trust_reset != 0;

	// votes ::= SEQUENCE OF INTEGER
	if (mbedtls_asn1_get_tag(&p, end, &len, kSequence) != 0) {
		return SCION_ERR_TRC_INVALID;
	}
	contents.votes = { p, len };
	p += len;

	// A base TRC has no predecessor to vote on or to stay valid after it
	if (trc.base == trc.serial && (trc.grace_period != 0 || !contents.votes.empty())) {
		return SCION_ERR_TRC_INVALID;
	}

	int quorum;
	if (mbedtls_asn1_get_int(&p, end, &quorum) != 0 || quorum < 1 || quorum > UINT8_MAX) {
		return SCION_ERR_TRC_INVALID;
	}
	trc.quorum = static_cast<std::uint8_t>(quorum);

	// coreASes and authoritativeASes, followed by the description
	const unsigned char *core_ases = p;
	if (!skip(&p, end)) {
		return SCION_ERR_TRC_INVALID;
	}
	contents.core_ases = { core_ases, static_cast<std::size_t>(p - core_ases) };
	const unsigned char *authoritative_ases = p;
	if (!skip(&p, end)) {
		return SCION_ERR_TRC_INVALID;
	}
	contents.authoritative_ases = { authoritative_ases, static_cast<std::size_t>(p - authoritative_ases) };
	if (!skip(&p, end)) {
		return SCION_ERR_TRC_INVALID;
	}

	// certificates ::= SEQUENCE OF Certificate
	if (mbedtls_asn1_get_tag(&p, end, &len, kSequence) != 0 || p + len != end) {
		return SCION_ERR_TRC_INVALID;
	}
	contents.certs = { p, len };

	return parse_trc_certificates(p, end, trc);
}

// Reads an OID into a buffer of mbedTLS
bool get_oid(unsigned char **p, const unsigned char *end, mbedtls_x509_buf &oid)
{
	if (mbedtls_asn1_get_tag(p, end, &oid.len, MBEDTLS_ASN1_OID) != 0) {
		return false;
	}
	oid.p = *p;
	*p += oid.len;
	return true;
}

// Reads a TRC, a CMS signed message, see RFC 5652
Error parse_signed_trc(unsigned char *p, const unsigned char *end, Trc &trc, TrcContents &contents)
{
	std::size_t len;

	// ContentInfo ::= SEQUENCE { contentType OBJECT IDENTIFIER, content [0] EXPLICIT SignedData }
	mbedtls_x509_buf oid{};
	if (mbedtls_asn1_get_tag(&p, end, &len, kSequence) != 0 || p + len != end || !get_oid(&p, end, oid)) {
		return SCION_ERR_TRC_INVALID;
	}
	if (!oid_equal(kOidCmsSignedData, oid) || mbedtls_asn1_get_tag(&p, end, &len, kExplicit0) != 0) {
		return SCION_ERR_TRC_INVALID;
	}

	// SignedData ::= SEQUENCE { version INTEGER, digestAlgorithms SET, encapContentInfo EncapsulatedContentInfo,
	// certificates [0] IMPLICIT OPTIONAL, crls [1] IMPLICIT OPTIONAL, signerInfos SET OF SignerInfo }
	int version;
	if (mbedtls_asn1_get_tag(&p, end, &len, kSequence) != 0 || mbedtls_asn1_get_int(&p, end, &version) != 0
		|| version != 1 || !skip(&p, end)) {
		return SCION_ERR_TRC_INVALID;
	}

	// EncapsulatedContentInfo ::= SEQUENCE { eContentType OBJECT IDENTIFIER, eContent [0] EXPLICIT OCTET STRING }
	if (mbedtls_asn1_get_tag(&p, end, &len, kSequence) != 0 || !get_oid(&p, end, oid)) {
		return SCION_ERR_TRC_INVALID;
	}
	if (!oid_equal(kOidCmsData, oid) || mbedtls_asn1_get_tag(&p, end, &len, kExplicit0) != 0
		|| mbedtls_asn1_get_tag(&p, end, &len, MBEDTLS_ASN1_OCTET_STRING) != 0) {
		return SCION_ERR_TRC_INVALID;
	}
	contents.payload = { p, len };
	p += len;

	// The certificates and CRLs of the signed message are not used, the certificates are in the payload
	while (p < end && (*p == (kExplicit0 | 0) || *p == (kExplicit0 | 1))) {
		if (!skip(&p, end)) {
			return SCION_ERR_TRC_INVALID;
		}
	}
	if (mbedtls_asn1_get_tag(&p, end, &len, kSet) != 0) {
		return SCION_ERR_TRC_INVALID;
	}
	contents.signer_infos = { p, len };

	return parse_trc_payload(
		contents.payload.data(), contents.payload.data() + contents.payload.size(), trc, contents);
}

// A signer info of a CMS signed message, see RFC 5652, section 5.3
struct SignerInfo {
	// The signer is identified by the issuer and serial number of its certificate (version 1) or by its subject key ID
	// (version 3)
	int version = 0;
	mbedtls_x509_buf issuer{};
	mbedtls_x509_buf serial{};
	mbedtls_x509_buf subject_key_id{};
	mbedtls_x509_buf digest_algorithm{};
	// The signed attributes, with their tag and length, and the message digest among them
	mbedtls_x509_buf signed_attrs{};
	mbedtls_x509_buf message_digest{};
	mbedtls_x509_buf signature_algorithm{};
	mbedtls_x509_buf signature{};
};

// Finds the message digest attribute among the signed attributes, of which there must be exactly one
bool find_message_digest(unsigned char *p, const unsigned char *end, mbedtls_x509_buf &message_digest)
{
	bool found = false;
	while (p < end) {
		// Attribute ::= SEQUENCE { attrType OBJECT IDENTIFIER, attrValues SET OF AttributeValue }
		std::size_t len;
		mbedtls_x509_buf oid{};
		if (mbedtls_asn1_get_tag(&p, end, &len, kSequence) != 0) {
			return false;
		}
		const unsigned char *attr_end = p + len;
		if (!get_oid(&p, attr_end, oid)) {
			return false;
		}

		if (oid_equal(kOidPkcs9MessageDigest, oid)) {
			if (found || mbedtls_asn1_get_tag(&p, attr_end, &len, kSet) != 0
				|| mbedtls_asn1_get_tag(&p, attr_end, &message_digest.len, MBEDTLS_ASN1_OCTET_STRING) != 0
				|| p + message_digest.len != attr_end) {
				return false;
			}
			message_digest.p = p;
			found = true;
		}
		p = const_cast<unsigned char *>(attr_end);
	}

	return found;
}

// SignerInfo ::= SEQUENCE { version CMSVersion, sid SignerIdentifier, digestAlgorithm DigestAlgorithmIdentifier,
// signedAttrs [0] IMPLICIT SignedAttributes, signatureAlgorithm SignatureAlgorithmIdentifier,
// signature SignatureValue, unsignedAttrs [1] IMPLICIT UnsignedAttributes OPTIONAL }
bool parse_signer_info(unsigned char **p, const unsigned char *end, SignerInfo &si)
{
	si = SignerInfo{};

	std::size_t len;
	if (mbedtls_asn1_get_tag(p, end, &len, kSequence) != 0) {
		return false;
	}
	const unsigned char *si_end = *p + len;

	if (mbedtls_asn1_get_int(p, si_end, &si.version) != 0) {
		return false;
	}
	if (si.version == 1) {
		// IssuerAndSerialNumber ::= SEQUENCE { issuer Name, serialNumber CertificateSerialNumber }
		if (mbedtls_asn1_get_tag(p, si_end, &len, kSequence) != 0) {
			return false;
		}
		const unsigned char *sid_end = *p + len;
		si.issuer.p = *p;
		if (!skip(p, sid_end)) {
			return false;
		}
		si.issuer.len = static_cast<std::size_t>(*p - si.issuer.p);
		if (mbedtls_asn1_get_tag(p, sid_end, &si.serial.len, MBEDTLS_ASN1_INTEGER) != 0
			|| *p + si.serial.len != sid_end) {
			return false;
		}
		si.serial.p = *p;
		*p += si.serial.len;
	} else if (si.version == 3) {
		// SubjectKeyIdentifier [0] IMPLICIT OCTET STRING
		if (mbedtls_asn1_get_tag(p, si_end, &si.subject_key_id.len, MBEDTLS_ASN1_CONTEXT_SPECIFIC | 0) != 0) {
			return false;
		}
		si.subject_key_id.p = *p;
		*p += si.subject_key_id.len;
	} else {
		return false;
	}

	mbedtls_x509_buf params{};
	if (mbedtls_asn1_get_alg(p, si_end, &si.digest_algorithm, &params) != 0) {
		return false;
	}

	// The signature signs the signed attributes, which hold the message digest of the content
	si.signed_attrs.p = *p;
	if (mbedtls_asn1_get_tag(p, si_end, &len, kExplicit0 | 0) != 0
		|| !find_message_digest(*p, *p + len, si.message_digest)) {
		return false;
	}
	*p += len;
	si.signed_attrs.len = static_cast<std::size_t>(*p - si.signed_attrs.p);

	if (mbedtls_asn1_get_alg(p, si_end, &si.signature_algorithm, &params) != 0
		|| mbedtls_asn1_get_tag(p, si_end, &si.signature.len, MBEDTLS_ASN1_OCTET_STRING) != 0) {
		return false;
	}
	si.signature.p = *p;

	// The unsigned attributes are not used
	*p = const_cast<unsigned char *>(si_end);
	return true;
}

bool is_signer(const SignerInfo &si, const mbedtls_x509_crt &crt)
{
	if (si.version == 1) {
		return equal_bufs(si.issuer, crt.issuer_raw) && equal_bufs(si.serial, crt.serial);
	}
	return equal_bufs(si.subject_key_id, crt.subject_key_id);
}

struct HashAlgorithm {
	std::span<const char> digest_oid;
	std::span<const char> ecdsa_oid;
	psa_algorithm_t hash_alg;
	mbedtls_md_type_t md_type;
};

template <std::size_t N, std::size_t M>
constexpr HashAlgorithm hash_algorithm(
	const char (&digest_oid)[N], const char (&ecdsa_oid)[M], psa_algorithm_t hash_alg, mbedtls_md_type_t md_type)
{
	return { { digest_oid, N - 1 }, { ecdsa_oid, M - 1 }, hash_alg, md_type };
}

const std::array<HashAlgorithm, 3> kHashAlgorithms = {
	hash_algorithm(MBEDTLS_OID_DIGEST_ALG_SHA256, MBEDTLS_OID_ECDSA_SHA256, PSA_ALG_SHA_256, MBEDTLS_MD_SHA256),
	hash_algorithm(MBEDTLS_OID_DIGEST_ALG_SHA384, MBEDTLS_OID_ECDSA_SHA384, PSA_ALG_SHA_384, MBEDTLS_MD_SHA384),
	hash_algorithm(MBEDTLS_OID_DIGEST_ALG_SHA512, MBEDTLS_OID_ECDSA_SHA512, PSA_ALG_SHA_512, MBEDTLS_MD_SHA512),
};

// The hash algorithm of a digest algorithm, or of an ECDSA signature algorithm, nullptr if it is not supported
const HashAlgorithm *find_hash_algorithm(const mbedtls_x509_buf &oid, bool ecdsa)
{
	for (const HashAlgorithm &alg : kHashAlgorithms) {
		const std::span<const char> alg_oid = ecdsa ? alg.ecdsa_oid : alg.digest_oid;
		if (oid.len == alg_oid.size() && std::memcmp(oid.p, alg_oid.data(), alg_oid.size()) == 0) {
			return &alg;
		}
	}
	return nullptr;
}

// Verifies the signature of a signer info over a payload with the key of a certificate
Error verify_signer_info(const SignerInfo &si, const mbedtls_x509_crt &crt, std::span<const unsigned char> payload)
{
	const HashAlgorithm *digest_alg = find_hash_algorithm(si.digest_algorithm, false);
	const HashAlgorithm *signature_alg = find_hash_algorithm(si.signature_algorithm, true);
	if (digest_alg == nullptr || signature_alg == nullptr) {
		return SCION_ERR_TRC_INVALID;
	}

	std::array<std::uint8_t, PSA_HASH_MAX_SIZE> digest;
	std::size_t digest_len;
	const psa_status_t status = psa_hash_compute(
		digest_alg->hash_alg, payload.data(), payload.size(), digest.data(), digest.size(), &digest_len);
	if (status != PSA_SUCCESS) {
		return SCION_ERR_MEM_ALLOC_FAIL;
	}
	if (digest_len != si.message_digest.len || std::memcmp(digest.data(), si.message_digest.p, digest_len) != 0) {
		return SCION_ERR_TRC_INVALID;
	}

	// The signed attributes are signed with the tag of a SET instead of their implicit tag
	std::uint8_t set_tag = kSet;
	const std::array<iovec, 2> parts = { iovec{ &set_tag, 1 },
		iovec{ si.signed_attrs.p + 1, si.signed_attrs.len - 1 } };
	const Error err = cert_verify_signature(
		crt, signature_alg->hash_alg, signature_alg->md_type, parts, { si.signature.p, si.signature.len });
	return err == SCION_ERR_SIGNATURE_INVALID ? SCION_ERR_TRC_INVALID : err;
}

// Verifies that a certificate signed a TRC: a signer info of the TRC is of the certificate, and all of them verify
Error verify_signed_by(const TrcContents &contents, const mbedtls_x509_crt &crt)
{
	bool signed_by = false;
	unsigned char *p = contents.signer_infos.data();
	const unsigned char *end = p + contents.signer_infos.size();
	while (p < end) {
		SignerInfo si;
		if (!parse_signer_info(&p, end, si)) {
			return SCION_ERR_TRC_INVALID;
		}
		if (!is_signer(si, crt)) {
			continue;
		}

		const Error err = verify_signer_info(si, crt, contents.payload);
		if (err != kOk) {
			return err;
		}
		signed_by = true;
	}

	return signed_by ? kOk : SCION_ERR_TRC_INVALID;
}

// The parsed parts of a TRC that a TRC update is verified with
struct TrcUpdatePart {
	TrcContents contents;
	Certs certs;
	// The indices of the certificates of the predecessor that voted for the TRC
	std::vector<int> votes;
};

Error parse_trc_update_part(const Trc &trc, TrcUpdatePart &part)
{
	// The parts of the TRC that it does not keep are read from its encoding again, which was parsed before
	auto *der = const_cast<unsigned char *>(trc.der.data());
	Trc parsed;
	Error err = parse_signed_trc(der, der + trc.der.size(), parsed, part.contents);
	if (err != kOk) {
		return err;
	}

	err = parse_certificates(
		part.contents.certs.data(), part.contents.certs.data() + part.contents.certs.size(), part.certs);
	if (err != kOk) {
		return err;
	}

	// votes ::= SEQUENCE OF INTEGER, each the index of a certificate in the predecessor
	unsigned char *p = part.contents.votes.data();
	const unsigned char *end = p + part.contents.votes.size();
	while (p < end) {
		int vote;
		if (mbedtls_asn1_get_int(&p, end, &vote) != 0) {
			return SCION_ERR_TRC_INVALID;
		}
		for (const int other : part.votes) {
			if (other == vote) {
				return SCION_ERR_TRC_INVALID;
			}
		}
		part.votes.push_back(vote);
	}

	return kOk;
}

std::size_t count_certs(const mbedtls_x509_crt *certs, CertType type)
{
	std::size_t count = 0;
	for (const mbedtls_x509_crt *crt = certs; crt != nullptr; crt = crt->next) {
		count += cert_classify(*crt) == type ? 1U : 0U;
	}
	return count;
}

// Finds the certificate of a type with the subject of a certificate, -1 if there is none
int find_by_subject(const mbedtls_x509_crt *certs, CertType type, const mbedtls_x509_crt &crt)
{
	int index = 0;
	for (const mbedtls_x509_crt *cur = certs; cur != nullptr; cur = cur->next, index++) {
		if (equal_bufs(cur->subject_raw, crt.subject_raw) && cert_classify(*cur) == type) {
			return index;
		}
	}
	return -1;
}

bool equal_certs(const mbedtls_x509_crt &a, const mbedtls_x509_crt &b)
{
	return equal_bufs(a.raw, b.raw);
}

/*
 * Checks the rules of a regular update: it changes only the certificates of the root and of the regular voters, which
 * must vote or acknowledge the update with the certificate of the predecessor, and the votes are cast by regular
 * voters.
 */
Error verify_regular_update(
	const TrcUpdatePart &next, const TrcUpdatePart &pred, const Trc &trc, const Trc &predecessor)
{
	if (trc.quorum != predecessor.quorum || !equal_spans(next.contents.core_ases, pred.contents.core_ases)
		|| !equal_spans(next.contents.authoritative_ases, pred.contents.authoritative_ases)) {
		return SCION_ERR_TRC_INVALID;
	}

	for (const CertType type : { CertType::Sensitive, CertType::Root, CertType::Regular }) {
		if (count_certs(next.certs.get(), type) != count_certs(pred.certs.get(), type)) {
			return SCION_ERR_TRC_INVALID;
		}
	}

	for (const mbedtls_x509_crt *crt = next.certs.get(); crt != nullptr; crt = crt->next) {
		const CertType type = cert_classify(*crt);
		const int pred_index = find_by_subject(pred.certs.get(), type, *crt);
		if (pred_index < 0) {
			return SCION_ERR_TRC_INVALID;
		}

		const mbedtls_x509_crt *pred_crt = cert_at(pred.certs.get(), static_cast<std::size_t>(pred_index));
		if (equal_certs(*crt, *pred_crt)) {
			continue;
		}

		Error err = kOk;
		if (type == CertType::Sensitive) {
			err = SCION_ERR_TRC_INVALID;
		} else if (type == CertType::Root) {
			// A changed root certificate acknowledges the update with its certificate of the predecessor
			err = verify_signed_by(next.contents, *pred_crt);
		} else {
			// A changed regular voting certificate votes with its certificate of the predecessor
			bool voted = false;
			for (const int vote : next.votes) {
				voted = voted || vote == pred_index;
			}
			err = voted ? kOk : SCION_ERR_TRC_INVALID;
		}
		if (err != kOk) {
			return err;
		}
	}

	return kOk;
}

} // namespace

Result<Trc> trc_parse(std::span<const std::uint8_t> buf)
{
	const Error err = cert_init();
	if (err != kOk) {
		return fail(err);
	}

	// The TRC keeps its encoding, which a TRC update is verified with
	Trc trc;
	trc.der.assign(buf.begin(), buf.end());

	TrcContents contents;
	unsigned char *der = trc.der.data();
	const Error parse_err = parse_signed_trc(der, der + trc.der.size(), trc, contents);
	if (parse_err != kOk) {
		return fail(parse_err);
	}

	return trc;
}

Error trc_verify_update(const Trc &trc, const Trc &predecessor)
{
	if (trc.isd != predecessor.isd || trc.base != predecessor.base || trc.serial != predecessor.serial + 1
		|| trc.no_trust_reset != predecessor.no_trust_reset) {
		return SCION_ERR_TRC_INVALID;
	}

	Error err = cert_init();
	if (err != kOk) {
		return err;
	}

	TrcUpdatePart next;
	TrcUpdatePart pred;
	err = parse_trc_update_part(trc, next);
	if (err == kOk) {
		err = parse_trc_update_part(predecessor, pred);
	}
	if (err != kOk) {
		return err;
	}

	if (next.votes.size() < predecessor.quorum) {
		return SCION_ERR_TRC_INVALID;
	}

	// The votes of a regular update are cast by regular voters, the ones of a sensitive update by sensitive voters
	const mbedtls_x509_crt *first_voter
		= next.votes[0] < 0 ? nullptr : cert_at(pred.certs.get(), static_cast<std::size_t>(next.votes[0]));
	const bool is_regular = first_voter != nullptr && cert_classify(*first_voter) == CertType::Regular;
	const CertType voter_type = is_regular ? CertType::Regular : CertType::Sensitive;

	if (is_regular) {
		err = verify_regular_update(next, pred, trc, predecessor);
		if (err != kOk) {
			return err;
		}
	}

	for (const int vote : next.votes) {
		const mbedtls_x509_crt *voter = vote < 0 ? nullptr : cert_at(pred.certs.get(), static_cast<std::size_t>(vote));
		if (voter == nullptr || voter->raw.p == nullptr || cert_classify(*voter) != voter_type) {
			return SCION_ERR_TRC_INVALID;
		}
		err = verify_signed_by(next.contents, *voter);
		if (err != kOk) {
			return err;
		}
	}

	// The voters that the predecessor does not have prove that they hold their keys
	for (const mbedtls_x509_crt *crt = next.certs.get(); crt != nullptr; crt = crt->next) {
		const CertType type = cert_classify(*crt);
		if (type != CertType::Sensitive && type != CertType::Regular) {
			continue;
		}
		const int pred_index = find_by_subject(pred.certs.get(), type, *crt);
		if (pred_index >= 0 && equal_certs(*crt, *cert_at(pred.certs.get(), static_cast<std::size_t>(pred_index)))) {
			continue;
		}
		err = verify_signed_by(next.contents, *crt);
		if (err != kOk) {
			return err;
		}
	}

	return kOk;
}

} // namespace scion::pki
