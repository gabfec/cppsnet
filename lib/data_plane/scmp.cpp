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

#include "data_plane/scmp.hpp"

#include <cassert>
#include <cinttypes>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "scion/scion.h"
#include "scion/scion_scmp.h"
#include "util/endian.hpp"

namespace scion {

namespace {

constexpr std::size_t kScmpEchoHdrLen = kScmpHdrLen + 4;

const char *destination_unreachable_code_str(std::uint8_t code)
{
	switch (code) {
	case SCION_SCMP_CODE_DESTINATION_UNREACHABLE_NO_ROUTE:
		return "no route to destination";
	case SCION_SCMP_CODE_DESTINATION_UNREACHABLE_ADMINISTRATIVELY_DENIED:
		return "communication administratively denied";
	case SCION_SCMP_CODE_DESTINATION_UNREACHABLE_BEYOND_SCOPE:
		return "beyond scope of source address";
	case SCION_SCMP_CODE_DESTINATION_UNREACHABLE_ADDRESS_UNREACHABLE:
		return "address unreachable";
	case SCION_SCMP_CODE_DESTINATION_UNREACHABLE_PORT_UNREACHABLE:
		return "port unreachable";
	case SCION_SCMP_CODE_DESTINATION_UNREACHABLE_SOURCE_ADDRESS_FAILED_POLICY:
		return "source address failed ingress/egress policy";
	case SCION_SCMP_CODE_DESTINATION_UNREACHABLE_REJECT_ROUTE:
		return "reject route to destination";
	default:
		return "unknown";
	}
}

const char *parameter_problem_code_str(std::uint8_t code)
{
	switch (code) {
	case SCION_SCMP_CODE_PARAMETER_PROBLEM_ERRONEOUS_HEADER_FIELD:
		return "erroneous header field";
	case SCION_SCMP_CODE_PARAMETER_PROBLEM_UNKNOWN_NEXT_HEADER:
		return "unknown next header type";
	case SCION_SCMP_CODE_PARAMETER_PROBLEM_INVALID_COMMON_HEADER:
		return "invalid common header";
	case SCION_SCMP_CODE_PARAMETER_PROBLEM_UNKNOWN_VERSION:
		return "unknown SCION version";
	case SCION_SCMP_CODE_PARAMETER_PROBLEM_FLOW_ID_REQUIRED:
		return "flow ID required";
	case SCION_SCMP_CODE_PARAMETER_PROBLEM_INVALID_PACKET_SIZE:
		return "invalid packet size";
	case SCION_SCMP_CODE_PARAMETER_PROBLEM_UNKNOWN_PATH_TYPE:
		return "unknown path type";
	case SCION_SCMP_CODE_PARAMETER_PROBLEM_UNKNOWN_ADDRESS_FORMAT:
		return "unknown address format";
	case SCION_SCMP_CODE_PARAMETER_PROBLEM_INVALID_ADDRESS_HEADER:
		return "invalid address header";
	case SCION_SCMP_CODE_PARAMETER_PROBLEM_INVALID_SOURCE_ADDRESS:
		return "invalid source address";
	case SCION_SCMP_CODE_PARAMETER_PROBLEM_INVALID_DESTINATION_ADDRESS:
		return "invalid destination address";
	case SCION_SCMP_CODE_PARAMETER_PROBLEM_NON_LOCAL_DELIVERY:
		return "non-local delivery";
	case SCION_SCMP_CODE_PARAMETER_PROBLEM_INVALID_PATH:
		return "invalid path";
	case SCION_SCMP_CODE_PARAMETER_PROBLEM_UNKNOWN_HOP_FIELD_INGRESS:
		return "unknown hop field ingress interface";
	case SCION_SCMP_CODE_PARAMETER_PROBLEM_UNKNOWN_HOP_FIELD_EGRESS:
		return "unknown hop field egress interface";
	case SCION_SCMP_CODE_PARAMETER_PROBLEM_INVALID_HOP_FIELD_MAC:
		return "invalid hop field MAC";
	case SCION_SCMP_CODE_PARAMETER_PROBLEM_PATH_EXPIRED:
		return "path expired";
	case SCION_SCMP_CODE_PARAMETER_PROBLEM_INVALID_SEGMENT_CHANGE:
		return "invalid segment change";
	case SCION_SCMP_CODE_PARAMETER_PROBLEM_INVALID_EXTENSION_HEADER:
		return "invalid extension header";
	case SCION_SCMP_CODE_PARAMETER_PROBLEM_UNKNOWN_HOP_BY_HOP_OPTION:
		return "unknown hop-by-hop option";
	case SCION_SCMP_CODE_PARAMETER_PROBLEM_UNKNOWN_END_TO_END_OPTION:
		return "unknown end-to-end option";
	default:
		return "unknown";
	}
}

// Returns the size of the type specific information that follows the SCMP header, or -1 for an unknown type.
int error_info_len(scion_scmp_type type)
{
	switch (static_cast<int>(type)) {
	case SCION_SCMP_TYPE_DESTINATION_UNREACHABLE:
	case SCION_SCMP_TYPE_PACKET_TOO_BIG:
	case SCION_SCMP_TYPE_PARAMETER_PROBLEM:
		return 4;
	case SCION_SCMP_TYPE_EXTERNAL_INTERFACE_DOWN:
		// ISD-AS and interface
		return 16;
	case SCION_SCMP_TYPE_INTERNAL_CONNECTIVITY_DOWN:
		// ISD-AS, ingress interface and egress interface
		return 24;
	default:
		return -1;
	}
}

// Appends a formatted string to buf. used is the length the string would have if buf was large enough.
__attribute__((format(printf, 4, 5))) void append(char *buf, std::size_t buf_len, std::size_t *used, const char *format, ...)
{
	va_list args;
	va_start(args, format);
	int len;
	if (*used < buf_len) {
		len = vsnprintf(buf + *used, buf_len - *used, format, args);
	} else {
		len = vsnprintf(nullptr, 0, format, args);
	}
	va_end(args);

	assert(len >= 0);
	*used += static_cast<std::size_t>(len);
}

} // namespace

scion_scmp_type scmp_get_type(std::span<const std::uint8_t> buf) noexcept
{
	if (buf.size() < 1) {
		return static_cast<scion_scmp_type>(0);
	}

	return static_cast<scion_scmp_type>(buf[0]);
}

std::uint8_t scmp_get_code(std::span<const std::uint8_t> buf) noexcept
{
	if (buf.size() < 2) {
		return 0;
	}

	return buf[1];
}

bool scmp_is_error(std::span<const std::uint8_t> buf) noexcept
{
	return (static_cast<unsigned>(scmp_get_type(buf)) >> 7) == 0;
}

const char *scmp_type_str(scion_scmp_type type) noexcept
{
	switch (static_cast<int>(type)) {
	case SCION_SCMP_TYPE_DESTINATION_UNREACHABLE:
		return "destination unreachable";
	case SCION_SCMP_TYPE_PACKET_TOO_BIG:
		return "packet too big";
	case SCION_SCMP_TYPE_PARAMETER_PROBLEM:
		return "parameter problem";
	case SCION_SCMP_TYPE_EXTERNAL_INTERFACE_DOWN:
		return "external interface down";
	case SCION_SCMP_TYPE_INTERNAL_CONNECTIVITY_DOWN:
		return "internal connectivity down";
	case SCION_SCMP_TYPE_ECHO_REQUEST:
		return "echo request";
	case SCION_SCMP_TYPE_ECHO_REPLY:
		return "echo reply";
	case SCION_SCMP_TYPE_TRACEROUTE_REQUEST:
		return "traceroute request";
	case SCION_SCMP_TYPE_TRACEROUTE_REPLY:
		return "traceroute reply";
	default:
		return "unknown";
	}
}

const char *scmp_code_str(scion_scmp_type type, std::uint8_t code) noexcept
{
	switch (static_cast<int>(type)) {
	case SCION_SCMP_TYPE_DESTINATION_UNREACHABLE:
		return destination_unreachable_code_str(code);
	case SCION_SCMP_TYPE_PARAMETER_PROBLEM:
		return parameter_problem_code_str(code);
	case SCION_SCMP_TYPE_PACKET_TOO_BIG:
	case SCION_SCMP_TYPE_EXTERNAL_INTERFACE_DOWN:
	case SCION_SCMP_TYPE_INTERNAL_CONNECTIVITY_DOWN:
	case SCION_SCMP_TYPE_ECHO_REQUEST:
	case SCION_SCMP_TYPE_ECHO_REPLY:
	case SCION_SCMP_TYPE_TRACEROUTE_REQUEST:
	case SCION_SCMP_TYPE_TRACEROUTE_REPLY:
		return code == 0 ? "none" : "unknown";
	default:
		return "unknown";
	}
}

std::size_t scmp_error_len(const scion_scmp_error &error) noexcept
{
	const int info_len = error_info_len(error.type);
	if (info_len < 0) {
		return 0;
	}

	return kScmpHdrLen + static_cast<std::size_t>(info_len) + error.packet_length;
}

Error scmp_error_serialize(const scion_scmp_error &error, std::span<std::uint8_t> buf)
{
	assert(error.packet_length == 0 || error.packet);

	const int info_len = error_info_len(error.type);
	if (info_len < 0) {
		return SCION_ERR_PACKET_FIELD_INVALID;
	}

	const std::size_t len = scmp_error_len(error);
	if (buf.size() < len) {
		return SCION_ERR_BUF_TOO_SMALL;
	}

	std::uint8_t *out = buf.data();
	out[0] = static_cast<std::uint8_t>(error.type);
	out[1] = error.code;
	store_be16(out + 2, 0); // The socket sets the checksum, which covers the SCION header

	std::uint8_t *info = out + kScmpHdrLen;
	switch (static_cast<int>(error.type)) {
	case SCION_SCMP_TYPE_DESTINATION_UNREACHABLE:
		(void)std::memset(info, 0, 4);
		break;
	case SCION_SCMP_TYPE_PACKET_TOO_BIG:
		store_be16(info, 0);
		store_be16(info + 2, error.info.packet_too_big.mtu);
		break;
	case SCION_SCMP_TYPE_PARAMETER_PROBLEM:
		store_be16(info, 0);
		store_be16(info + 2, error.info.parameter_problem.pointer);
		break;
	case SCION_SCMP_TYPE_EXTERNAL_INTERFACE_DOWN:
		store_be64(info, error.info.external_interface_down.ia);
		store_be64(info + 8, error.info.external_interface_down.interface);
		break;
	case SCION_SCMP_TYPE_INTERNAL_CONNECTIVITY_DOWN:
		store_be64(info, error.info.internal_connectivity_down.ia);
		store_be64(info + 8, error.info.internal_connectivity_down.ingress_interface);
		store_be64(info + 16, error.info.internal_connectivity_down.egress_interface);
		break;
	default:
		// error_info_len() has rejected the types that are not errors
		break;
	}

	if (error.packet_length > 0) {
		(void)std::memcpy(info + info_len, error.packet, error.packet_length);
	}

	return kOk;
}

Error scmp_error_deserialize(std::span<const std::uint8_t> buf, scion_scmp_error &error)
{
	if (buf.size() < kScmpHdrLen) {
		return SCION_ERR_BUF_TOO_SMALL;
	}

	const scion_scmp_type type = static_cast<scion_scmp_type>(buf[0]);
	const int info_len = error_info_len(type);
	if (info_len < 0) {
		return SCION_ERR_PACKET_FIELD_INVALID;
	}

	const std::size_t header_len = kScmpHdrLen + static_cast<std::size_t>(info_len);
	if (buf.size() < header_len) {
		return SCION_ERR_BUF_TOO_SMALL;
	}

	const std::size_t packet_length = buf.size() - header_len;
	if (packet_length > UINT16_MAX) {
		return SCION_ERR_MSG_TOO_LARGE;
	}

	error = scion_scmp_error{};
	error.type = type;
	error.code = buf[1];

	const std::uint8_t *info = buf.data() + kScmpHdrLen;
	switch (static_cast<int>(type)) {
	case SCION_SCMP_TYPE_DESTINATION_UNREACHABLE:
		break;
	case SCION_SCMP_TYPE_PACKET_TOO_BIG:
		error.info.packet_too_big.mtu = load_be16(info + 2);
		break;
	case SCION_SCMP_TYPE_PARAMETER_PROBLEM:
		error.info.parameter_problem.pointer = load_be16(info + 2);
		break;
	case SCION_SCMP_TYPE_EXTERNAL_INTERFACE_DOWN:
		error.info.external_interface_down.ia = load_be64(info);
		error.info.external_interface_down.interface = load_be64(info + 8);
		break;
	case SCION_SCMP_TYPE_INTERNAL_CONNECTIVITY_DOWN:
		error.info.internal_connectivity_down.ia = load_be64(info);
		error.info.internal_connectivity_down.ingress_interface = load_be64(info + 8);
		error.info.internal_connectivity_down.egress_interface = load_be64(info + 16);
		break;
	default:
		// error_info_len() has rejected the types that are not errors
		break;
	}

	error.packet = packet_length > 0 ? info + info_len : nullptr;
	error.packet_length = static_cast<std::uint16_t>(packet_length);

	return kOk;
}

Error scmp_error_str(const scion_scmp_error &error, char *buf, std::size_t buf_len)
{
	const scion_scmp_error *scmp_error = &error;
	assert(buf || buf_len == 0);

	std::size_t used = 0;
	append(buf, buf_len, &used, "SCMP error: %s", scmp_type_str(scmp_error->type));

	const char *code = scmp_code_str(scmp_error->type, scmp_error->code);
	if (strcmp(code, "none") != 0) {
		append(buf, buf_len, &used, " (%s)", code);
	}

	char ia[SCION_IA_STRLEN];
	switch (static_cast<int>(scmp_error->type)) {
	case SCION_SCMP_TYPE_PACKET_TOO_BIG:
		append(buf, buf_len, &used, ", MTU %" PRIu16, scmp_error->info.packet_too_big.mtu);
		break;
	case SCION_SCMP_TYPE_PARAMETER_PROBLEM:
		append(buf, buf_len, &used, ", pointer %" PRIu16, scmp_error->info.parameter_problem.pointer);
		break;
	case SCION_SCMP_TYPE_EXTERNAL_INTERFACE_DOWN:
		(void)scion_ia_str(scmp_error->info.external_interface_down.ia, ia, sizeof(ia));
		append(
			buf, buf_len, &used, ", %s interface %" PRIu64, ia, scmp_error->info.external_interface_down.interface);
		break;
	case SCION_SCMP_TYPE_INTERNAL_CONNECTIVITY_DOWN:
		(void)scion_ia_str(scmp_error->info.internal_connectivity_down.ia, ia, sizeof(ia));
		append(buf, buf_len, &used, ", %s interfaces %" PRIu64 ">%" PRIu64, ia,
			scmp_error->info.internal_connectivity_down.ingress_interface,
			scmp_error->info.internal_connectivity_down.egress_interface);
		break;
	default:
		// The other types carry no further information.
		break;
	}

	return used < buf_len ? 0 : SCION_ERR_BUF_TOO_SMALL;
}

} // namespace scion

// The public functions of include/scion/scion_scmp.h

extern "C" {

uint16_t scion_scmp_echo_len(const struct scion_scmp_echo *scmp_echo)
{
	assert(scmp_echo);
	return static_cast<uint16_t>(scion::kScmpEchoHdrLen + scmp_echo->data_length);
}

int scion_scmp_echo_deserialize(const uint8_t *buf, uint16_t buf_len, struct scion_scmp_echo *scmp_echo)
{
	assert(scmp_echo);
	assert(buf);

	if (buf_len < scion::kScmpEchoHdrLen) {
		return SCION_ERR_BUF_TOO_SMALL;
	}

	const scion_scmp_type type = scion::scmp_get_type({ buf, buf_len });
	if (type != SCION_SCMP_TYPE_ECHO_REQUEST && type != SCION_SCMP_TYPE_ECHO_REPLY) {
		return SCION_ERR_PACKET_FIELD_INVALID;
	}

	if (buf[1] != 0) {
		return SCION_ERR_SCMP_CODE_INVALID;
	}

	const uint16_t data_len = static_cast<uint16_t>(buf_len - scion::kScmpEchoHdrLen);

	scmp_echo->type = type;
	scmp_echo->id = scion::load_be16(buf + 4);
	scmp_echo->seqno = scion::load_be16(buf + 6);
	scmp_echo->data = data_len > 0 ? buf + scion::kScmpEchoHdrLen : nullptr;
	scmp_echo->data_length = data_len;

	return 0;
}

int scion_scmp_echo_serialize(const struct scion_scmp_echo *scmp_echo, uint8_t *buf, uint16_t buf_len)
{
	assert(scmp_echo);
	assert(buf);

	if (buf_len < scion::kScmpEchoHdrLen + scmp_echo->data_length) {
		return SCION_ERR_BUF_TOO_SMALL;
	}

	buf[0] = static_cast<uint8_t>(scmp_echo->type);
	buf[1] = 0;
	scion::store_be16(buf + 2, 0); // The socket sets the checksum, which covers the SCION header
	scion::store_be16(buf + 4, scmp_echo->id);
	scion::store_be16(buf + 6, scmp_echo->seqno);

	if (scmp_echo->data_length > 0) {
		(void)memcpy(buf + scion::kScmpEchoHdrLen, scmp_echo->data, scmp_echo->data_length);
	}

	return 0;
}

int scion_scmp_traceroute_serialize(const struct scion_scmp_traceroute *scmp_traceroute, uint8_t *buf, size_t buf_len)
{
	assert(scmp_traceroute);
	assert(buf);

	if (buf_len < SCION_SCMP_TRACEROUTE_LEN) {
		return SCION_ERR_BUF_TOO_SMALL;
	}

	buf[0] = static_cast<uint8_t>(scmp_traceroute->type);
	buf[1] = 0;
	scion::store_be16(buf + 2, 0); // The socket sets the checksum, which covers the SCION header
	scion::store_be16(buf + 4, scmp_traceroute->id);
	scion::store_be16(buf + 6, scmp_traceroute->seqno);
	scion::store_be64(buf + 8, scmp_traceroute->ia);
	scion::store_be64(buf + 16, scmp_traceroute->interface);

	return 0;
}

int scion_scmp_traceroute_deserialize(const uint8_t *buf, size_t buf_len, struct scion_scmp_traceroute *scmp_traceroute)
{
	assert(buf || buf_len == 0);
	assert(scmp_traceroute);

	if (buf_len < SCION_SCMP_TRACEROUTE_LEN) {
		return SCION_ERR_BUF_TOO_SMALL;
	}

	if (buf[0] != SCION_SCMP_TYPE_TRACEROUTE_REQUEST && buf[0] != SCION_SCMP_TYPE_TRACEROUTE_REPLY) {
		return SCION_ERR_PACKET_FIELD_INVALID;
	}

	if (buf[1] != 0) {
		return SCION_ERR_SCMP_CODE_INVALID;
	}

	scmp_traceroute->type = static_cast<scion_scmp_type>(buf[0]);
	scmp_traceroute->id = scion::load_be16(buf + 4);
	scmp_traceroute->seqno = scion::load_be16(buf + 6);
	scmp_traceroute->ia = scion::load_be64(buf + 8);
	scmp_traceroute->interface = scion::load_be64(buf + 16);

	return 0;
}

int scion_scmp_error_str(const struct scion_scmp_error *scmp_error, char *buf, size_t buf_len)
{
	assert(scmp_error);

	return scion::scmp_error_str(*scmp_error, buf, buf_len);
}

void scion_scmp_error_print(const struct scion_scmp_error *scmp_error)
{
	char str[SCION_SCMP_ERROR_STRLEN];
	if (scion_scmp_error_str(scmp_error, str, sizeof(str)) == 0) {
		(void)printf("%s\n", str);
	}
}

} // extern "C"
