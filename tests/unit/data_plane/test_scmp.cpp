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

#include <array>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "data_plane/scmp.hpp"
#include "scion/scion_scmp.h"
#include "testing.hpp"

namespace {

using Bytes = std::vector<std::uint8_t>;

TEST_CASE("scmp: serialize_scmp_echo")
{
	// clang-format off
	std::uint8_t data[] = {
		0x18, 0x09, 0x58, 0x68, 0x86, 0x08, 0xb1, 0x10
	};
	// clang-format on

	scion_scmp_echo echo{};
	echo.type = static_cast<scion_scmp_type>(128);
	echo.id = 65534;
	echo.seqno = 1;
	echo.data = data;
	echo.data_length = 8;

	std::array<std::uint8_t, 16> buf{};
	CHECK(scion_scmp_echo_serialize(&echo, buf.data(), static_cast<std::uint16_t>(buf.size())) == 0);

	// clang-format off
	const std::array<std::uint8_t, 16> test_buf = {
		0x80, 0x00, 0x00, 0x00, 0xff, 0xfe, 0x00, 0x01,
		0x18, 0x09, 0x58, 0x68, 0x86, 0x08, 0xb1, 0x10
	};

	// Once checksum is implemented, use the following test buffer instead:
	// 	0x80, 0x00, 0x94, 0xf1, 0xff, 0xfe, 0x00, 0x01,
	// 	0x18, 0x09, 0x58, 0x68, 0x86, 0x08, 0xb1, 0x10
	// clang-format on

	CHECK(buf == test_buf);
	CHECK(scion_scmp_echo_len(&echo) == 16);
}

TEST_CASE("scmp: serialize_scmp_echo_buffer_too_small")
{
	std::uint8_t data[] = { 1, 2, 3, 4 };
	scion_scmp_echo echo{};
	echo.type = SCION_SCMP_TYPE_ECHO_REQUEST;
	echo.id = 1;
	echo.seqno = 2;
	echo.data_length = 4;
	echo.data = data;

	std::uint8_t buf[11];
	CHECK(scion_scmp_echo_serialize(&echo, buf, sizeof(buf)) == SCION_ERR_BUF_TOO_SMALL);
}

TEST_CASE("scmp: deserialize_scmp_echo")
{
	const std::uint8_t buf[] = { 0x80, 0x00, 0x00, 0x00, 0xff, 0xfe, 0x00, 0x01, 0x18, 0x09, 0x58 };

	scion_scmp_echo echo;
	CHECK(scion_scmp_echo_deserialize(buf, sizeof(buf), &echo) == 0);

	CHECK(echo.type == SCION_SCMP_TYPE_ECHO_REQUEST);
	CHECK(echo.id == 65534);
	CHECK(echo.seqno == 1);
	CHECK(echo.data_length == 3);
	// The data is not copied
	CHECK(echo.data == &buf[8]);
}

TEST_CASE("scmp: deserialize_scmp_echo_reply_without_data")
{
	const std::uint8_t buf[] = { 0x81, 0x00, 0x00, 0x00, 0x00, 0x07, 0x00, 0x09 };

	scion_scmp_echo echo;
	CHECK(scion_scmp_echo_deserialize(buf, sizeof(buf), &echo) == 0);

	CHECK(echo.type == SCION_SCMP_TYPE_ECHO_REPLY);
	CHECK(echo.id == 7);
	CHECK(echo.seqno == 9);
	CHECK(echo.data_length == 0);
	CHECK(echo.data == nullptr);
}

TEST_CASE("scmp: deserialize_scmp_echo_buffer_too_small")
{
	const std::uint8_t buf[] = { 0x80, 0x00, 0x00, 0x00, 0x00, 0x07, 0x00 };

	scion_scmp_echo echo;
	CHECK(scion_scmp_echo_deserialize(buf, sizeof(buf), &echo) == SCION_ERR_BUF_TOO_SMALL);
}

TEST_CASE("scmp: deserialize_scmp_echo_invalid_type")
{
	// Type 1 is "destination unreachable", not an echo message.
	const std::uint8_t buf[] = { 0x01, 0x00, 0x00, 0x00, 0x00, 0x07, 0x00, 0x09 };

	scion_scmp_echo echo;
	CHECK(scion_scmp_echo_deserialize(buf, sizeof(buf), &echo) == SCION_ERR_PACKET_FIELD_INVALID);
}

TEST_CASE("scmp: deserialize_scmp_echo_invalid_code")
{
	const std::uint8_t buf[] = { 0x80, 0x01, 0x00, 0x00, 0x00, 0x07, 0x00, 0x09 };

	scion_scmp_echo echo;
	CHECK(scion_scmp_echo_deserialize(buf, sizeof(buf), &echo) == SCION_ERR_SCMP_CODE_INVALID);
}

TEST_CASE("scmp: scmp_type_code_and_error")
{
	// Destination unreachable (type 1), code 2.
	const std::uint8_t error[] = { 0x01, 0x02 };
	CHECK(scion::scmp_get_type(error) == 1);
	CHECK(scion::scmp_get_code(error) == 2);
	CHECK(scion::scmp_is_error(error));

	// Echo request (type 128) is an informational message.
	const std::uint8_t echo[] = { 0x80, 0x00 };
	CHECK(scion::scmp_get_type(echo) == 128);
	CHECK(scion::scmp_get_code(echo) == 0);
	CHECK_FALSE(scion::scmp_is_error(echo));
}

TEST_CASE("scmp: scmp_type_and_code_of_short_buffer")
{
	const std::uint8_t buf[] = { 0x80 };

	CHECK(scion::scmp_get_type(buf) == 128);
	CHECK(scion::scmp_get_code(buf) == 0);
	CHECK(scion::scmp_get_type(std::span<const std::uint8_t>(buf, 0)) == 0);
}

// Every SCMP error message type with its serialized form.
struct ErrorCase {
	scion_scmp_error error;
	Bytes bytes;
};

const std::uint8_t kQuotedPacket[] = { 0xaa, 0xbb, 0xcc };

scion_scmp_error make_error(scion_scmp_type type, std::uint8_t code = 0)
{
	scion_scmp_error error{};
	error.type = type;
	error.code = code;
	return error;
}

std::vector<ErrorCase> error_cases()
{
	std::vector<ErrorCase> cases;

	// Destination unreachable, port unreachable, with a quoted packet
	scion_scmp_error error
		= make_error(SCION_SCMP_TYPE_DESTINATION_UNREACHABLE, SCION_SCMP_CODE_DESTINATION_UNREACHABLE_PORT_UNREACHABLE);
	error.packet = const_cast<std::uint8_t *>(kQuotedPacket);
	error.packet_length = sizeof(kQuotedPacket);
	cases.push_back({ error, { 0x01, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xaa, 0xbb, 0xcc } });

	// Packet too big, MTU 1400
	error = make_error(SCION_SCMP_TYPE_PACKET_TOO_BIG);
	error.info.packet_too_big.mtu = 1400;
	cases.push_back({ error, { 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x78 } });

	// Parameter problem, invalid hop field MAC, pointing to byte 258
	error = make_error(SCION_SCMP_TYPE_PARAMETER_PROBLEM, SCION_SCMP_CODE_PARAMETER_PROBLEM_INVALID_HOP_FIELD_MAC);
	error.info.parameter_problem.pointer = 258;
	cases.push_back({ error, { 0x04, 0x33, 0x00, 0x00, 0x00, 0x00, 0x01, 0x02 } });

	// External interface down, interface 42 of 1-ff00:0:111
	error = make_error(SCION_SCMP_TYPE_EXTERNAL_INTERFACE_DOWN);
	error.info.external_interface_down.ia = 0x1ff0000000111;
	error.info.external_interface_down.interface = 42;
	cases.push_back({ error,
		{ 0x05, 0x00, 0x00, 0x00, 0x00, 0x01, 0xff, 0x00, 0x00, 0x00, 0x01, 0x11, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
			0x00, 0x2a } });

	// Internal connectivity down, interface 1 to interface 2 of 1-ff00:0:111
	error = make_error(SCION_SCMP_TYPE_INTERNAL_CONNECTIVITY_DOWN);
	error.info.internal_connectivity_down.ia = 0x1ff0000000111;
	error.info.internal_connectivity_down.ingress_interface = 1;
	error.info.internal_connectivity_down.egress_interface = 2;
	cases.push_back({ error,
		{ 0x06, 0x00, 0x00, 0x00, 0x00, 0x01, 0xff, 0x00, 0x00, 0x00, 0x01, 0x11, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
			0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02 } });

	return cases;
}

void check_scmp_error_equal(const scion_scmp_error &actual, const scion_scmp_error &expected)
{
	CHECK(actual.type == expected.type);
	CHECK(actual.code == expected.code);

	switch (expected.type) {
	case SCION_SCMP_TYPE_DESTINATION_UNREACHABLE:
		break;
	case SCION_SCMP_TYPE_PACKET_TOO_BIG:
		CHECK(actual.info.packet_too_big.mtu == expected.info.packet_too_big.mtu);
		break;
	case SCION_SCMP_TYPE_PARAMETER_PROBLEM:
		CHECK(actual.info.parameter_problem.pointer == expected.info.parameter_problem.pointer);
		break;
	case SCION_SCMP_TYPE_EXTERNAL_INTERFACE_DOWN:
		CHECK(actual.info.external_interface_down.ia == expected.info.external_interface_down.ia);
		CHECK(actual.info.external_interface_down.interface == expected.info.external_interface_down.interface);
		break;
	case SCION_SCMP_TYPE_INTERNAL_CONNECTIVITY_DOWN:
		CHECK(actual.info.internal_connectivity_down.ia == expected.info.internal_connectivity_down.ia);
		CHECK(actual.info.internal_connectivity_down.ingress_interface
			  == expected.info.internal_connectivity_down.ingress_interface);
		CHECK(actual.info.internal_connectivity_down.egress_interface
			  == expected.info.internal_connectivity_down.egress_interface);
		break;
	default:
		break;
	}

	CHECK(actual.packet_length == expected.packet_length);
	if (expected.packet_length > 0) {
		REQUIRE(actual.packet != nullptr);
		CHECK(std::memcmp(actual.packet, expected.packet, expected.packet_length) == 0);
	} else {
		CHECK(actual.packet == nullptr);
	}
}

TEST_CASE("scmp: serialize_scmp_error")
{
	for (const ErrorCase &c : error_cases()) {
		CHECK(scion::scmp_error_len(c.error) == c.bytes.size());

		std::array<std::uint8_t, 64> buf{};
		CHECK(scion::scmp_error_serialize(c.error, buf) == 0);
		CHECK(std::memcmp(buf.data(), c.bytes.data(), c.bytes.size()) == 0);
	}
}

TEST_CASE("scmp: deserialize_scmp_error")
{
	for (const ErrorCase &c : error_cases()) {
		scion_scmp_error error;
		CHECK(scion::scmp_error_deserialize(c.bytes, error) == 0);
		check_scmp_error_equal(error, c.error);

		// The quoted packet is at the end of the message, it is not copied
		if (error.packet_length > 0) {
			CHECK(error.packet == c.bytes.data() + c.bytes.size() - error.packet_length);
		}
	}
}

TEST_CASE("scmp: serialize_scmp_error_buffer_too_small")
{
	for (const ErrorCase &c : error_cases()) {
		std::array<std::uint8_t, 64> buf{};
		CHECK(scion::scmp_error_serialize(c.error, std::span<std::uint8_t>(buf.data(), c.bytes.size() - 1))
			  == SCION_ERR_BUF_TOO_SMALL);
	}
}

TEST_CASE("scmp: scmp_error_unknown_type")
{
	scion_scmp_error error{};
	error.type = static_cast<scion_scmp_type>(3);

	std::array<std::uint8_t, 64> buf{};
	CHECK(scion::scmp_error_len(error) == 0);
	CHECK(scion::scmp_error_serialize(error, buf) == SCION_ERR_PACKET_FIELD_INVALID);

	// An informational message is not an error either.
	error.type = SCION_SCMP_TYPE_ECHO_REQUEST;
	CHECK(scion::scmp_error_len(error) == 0);
	CHECK(scion::scmp_error_serialize(error, buf) == SCION_ERR_PACKET_FIELD_INVALID);

	// 3 is unassigned, 128 is an informational message and 100 is reserved for private experimentation.
	const std::uint8_t types[] = { 0, 3, 100, 128 };
	for (std::uint8_t type : types) {
		const std::array<std::uint8_t, 8> msg = { type, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
		CHECK(scion::scmp_error_deserialize(msg, error) == SCION_ERR_PACKET_FIELD_INVALID);
	}
}

TEST_CASE("scmp: deserialize_scmp_error_too_short")
{
	const std::vector<ErrorCase> cases = error_cases();
	scion_scmp_error error;

	// Shorter than the SCMP header.
	CHECK(scion::scmp_error_deserialize(std::span<const std::uint8_t>(cases[0].bytes.data(), 3), error)
		  == SCION_ERR_BUF_TOO_SMALL);

	// The type specific information is cut off.
	for (std::size_t i = 1; i < cases.size(); i++) {
		CHECK(scion::scmp_error_deserialize(
				  std::span<const std::uint8_t>(cases[i].bytes.data(), cases[i].bytes.size() - 1), error)
			  == SCION_ERR_BUF_TOO_SMALL);
	}
}

TEST_CASE("scmp: deserialize_scmp_error_does_not_validate_code")
{
	// The code is not validated, so codes allocated in the future are still passed on.
	const std::array<std::uint8_t, 8> msg = { 0x01, 0x63, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };

	scion_scmp_error error;
	CHECK(scion::scmp_error_deserialize(msg, error) == 0);
	CHECK(error.code == 99);
	CHECK(error.packet == nullptr);
	CHECK(error.packet_length == 0);
}

TEST_CASE("scmp: scmp_type_str")
{
	CHECK(std::strcmp(scion::scmp_type_str(SCION_SCMP_TYPE_DESTINATION_UNREACHABLE), "destination unreachable") == 0);
	CHECK(std::strcmp(scion::scmp_type_str(SCION_SCMP_TYPE_INTERNAL_CONNECTIVITY_DOWN), "internal connectivity down")
		  == 0);
	CHECK(std::strcmp(scion::scmp_type_str(SCION_SCMP_TYPE_ECHO_REPLY), "echo reply") == 0);
	CHECK(std::strcmp(scion::scmp_type_str(static_cast<scion_scmp_type>(130)), "traceroute request") == 0);
	CHECK(std::strcmp(scion::scmp_type_str(static_cast<scion_scmp_type>(3)), "unknown") == 0);
	CHECK(std::strcmp(scion::scmp_type_str(static_cast<scion_scmp_type>(255)), "unknown") == 0);
}

TEST_CASE("scmp: scmp_code_str")
{
	CHECK(std::strcmp(scion::scmp_code_str(SCION_SCMP_TYPE_DESTINATION_UNREACHABLE,
							SCION_SCMP_CODE_DESTINATION_UNREACHABLE_PORT_UNREACHABLE),
			  "port unreachable")
		  == 0);
	CHECK(std::strcmp(scion::scmp_code_str(SCION_SCMP_TYPE_PARAMETER_PROBLEM, SCION_SCMP_CODE_PARAMETER_PROBLEM_PATH_EXPIRED),
			  "path expired")
		  == 0);
	CHECK(std::strcmp(scion::scmp_code_str(SCION_SCMP_TYPE_PACKET_TOO_BIG, 0), "none") == 0);
	CHECK(std::strcmp(scion::scmp_code_str(SCION_SCMP_TYPE_ECHO_REQUEST, 0), "none") == 0);
}

TEST_CASE("scmp: scmp_code_str_unknown")
{
	CHECK(std::strcmp(scion::scmp_code_str(SCION_SCMP_TYPE_DESTINATION_UNREACHABLE, 7), "unknown") == 0);
	CHECK(std::strcmp(scion::scmp_code_str(SCION_SCMP_TYPE_PARAMETER_PROBLEM, 2), "unknown") == 0);
	CHECK(std::strcmp(scion::scmp_code_str(SCION_SCMP_TYPE_PACKET_TOO_BIG, 1), "unknown") == 0);
	CHECK(std::strcmp(scion::scmp_code_str(static_cast<scion_scmp_type>(3), 0), "unknown") == 0);
}

TEST_CASE("scmp: serialize_scmp_traceroute_request")
{
	scion_scmp_traceroute traceroute{};
	traceroute.type = SCION_SCMP_TYPE_TRACEROUTE_REQUEST;
	traceroute.id = 65534;
	traceroute.seqno = 1;
	traceroute.ia = 0;
	traceroute.interface = 0;

	std::array<std::uint8_t, SCION_SCMP_TRACEROUTE_LEN> buf{};
	CHECK(scion_scmp_traceroute_serialize(&traceroute, buf.data(), buf.size()) == 0);

	// clang-format off
	const std::array<std::uint8_t, SCION_SCMP_TRACEROUTE_LEN> expected = {
		0x82, 0x00, 0x00, 0x00, 0xff, 0xfe, 0x00, 0x01,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
	};
	// clang-format on
	CHECK(buf == expected);
}

TEST_CASE("scmp: serialize_scmp_traceroute_reply")
{
	scion_scmp_traceroute traceroute{};
	traceroute.type = SCION_SCMP_TYPE_TRACEROUTE_REPLY;
	traceroute.id = 7;
	traceroute.seqno = 9;
	traceroute.ia = 0x0001ff0000000111;
	traceroute.interface = 42;

	std::array<std::uint8_t, SCION_SCMP_TRACEROUTE_LEN> buf{};
	CHECK(scion_scmp_traceroute_serialize(&traceroute, buf.data(), buf.size()) == 0);

	// clang-format off
	const std::array<std::uint8_t, SCION_SCMP_TRACEROUTE_LEN> expected = {
		0x83, 0x00, 0x00, 0x00, 0x00, 0x07, 0x00, 0x09,
		0x00, 0x01, 0xff, 0x00, 0x00, 0x00, 0x01, 0x11,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x2a
	};
	// clang-format on
	CHECK(buf == expected);
}

TEST_CASE("scmp: serialize_scmp_traceroute_buffer_too_small")
{
	scion_scmp_traceroute traceroute{};
	traceroute.type = SCION_SCMP_TYPE_TRACEROUTE_REQUEST;
	traceroute.id = 1;
	traceroute.seqno = 2;

	std::uint8_t buf[SCION_SCMP_TRACEROUTE_LEN - 1];
	CHECK(scion_scmp_traceroute_serialize(&traceroute, buf, sizeof(buf)) == SCION_ERR_BUF_TOO_SMALL);
}

TEST_CASE("scmp: deserialize_scmp_traceroute")
{
	// clang-format off
	const std::uint8_t buf[] = {
		0x83, 0x00, 0x00, 0x00, 0x00, 0x07, 0x00, 0x09,
		0x00, 0x01, 0xff, 0x00, 0x00, 0x00, 0x01, 0x11,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x2a
	};
	// clang-format on

	scion_scmp_traceroute traceroute;
	CHECK(scion_scmp_traceroute_deserialize(buf, sizeof(buf), &traceroute) == 0);

	CHECK(traceroute.type == SCION_SCMP_TYPE_TRACEROUTE_REPLY);
	CHECK(traceroute.id == 7);
	CHECK(traceroute.seqno == 9);
	CHECK(traceroute.ia == 0x0001ff0000000111);
	CHECK(traceroute.interface == 42);
}

TEST_CASE("scmp: deserialize_scmp_traceroute_round_trip")
{
	scion_scmp_traceroute in{};
	in.type = SCION_SCMP_TYPE_TRACEROUTE_REQUEST;
	in.id = 0xabcd;
	in.seqno = 0x1234;

	std::uint8_t buf[SCION_SCMP_TRACEROUTE_LEN];
	CHECK(scion_scmp_traceroute_serialize(&in, buf, sizeof(buf)) == 0);

	scion_scmp_traceroute out;
	CHECK(scion_scmp_traceroute_deserialize(buf, sizeof(buf), &out) == 0);
	CHECK(std::memcmp(&in, &out, sizeof(in)) == 0);
}

TEST_CASE("scmp: deserialize_scmp_traceroute_buffer_too_small")
{
	const std::uint8_t buf[SCION_SCMP_TRACEROUTE_LEN - 1] = { 0x82 };

	scion_scmp_traceroute traceroute;
	CHECK(scion_scmp_traceroute_deserialize(buf, sizeof(buf), &traceroute) == SCION_ERR_BUF_TOO_SMALL);
}

TEST_CASE("scmp: deserialize_scmp_traceroute_invalid_type")
{
	// Type 128 is an echo request, not a traceroute message.
	const std::uint8_t buf[SCION_SCMP_TRACEROUTE_LEN] = { 0x80 };

	scion_scmp_traceroute traceroute;
	CHECK(scion_scmp_traceroute_deserialize(buf, sizeof(buf), &traceroute) == SCION_ERR_PACKET_FIELD_INVALID);
}

TEST_CASE("scmp: deserialize_scmp_traceroute_invalid_code")
{
	const std::uint8_t buf[SCION_SCMP_TRACEROUTE_LEN] = { 0x82, 0x01 };

	scion_scmp_traceroute traceroute;
	CHECK(scion_scmp_traceroute_deserialize(buf, sizeof(buf), &traceroute) == SCION_ERR_SCMP_CODE_INVALID);
}

TEST_CASE("scmp: scmp_error_str")
{
	const scion_ia ia = 0x0001ff0000000111;

	struct Case {
		scion_scmp_error error;
		const char *expected;
	};
	std::vector<Case> cases;

	cases.push_back({ make_error(SCION_SCMP_TYPE_DESTINATION_UNREACHABLE,
						  SCION_SCMP_CODE_DESTINATION_UNREACHABLE_PORT_UNREACHABLE),
		"SCMP error: destination unreachable (port unreachable)" });

	scion_scmp_error error = make_error(SCION_SCMP_TYPE_PACKET_TOO_BIG);
	error.info.packet_too_big.mtu = 1280;
	cases.push_back({ error, "SCMP error: packet too big, MTU 1280" });

	error = make_error(SCION_SCMP_TYPE_PARAMETER_PROBLEM, SCION_SCMP_CODE_PARAMETER_PROBLEM_INVALID_HOP_FIELD_MAC);
	error.info.parameter_problem.pointer = 12;
	cases.push_back({ error, "SCMP error: parameter problem (invalid hop field MAC), pointer 12" });

	error = make_error(SCION_SCMP_TYPE_EXTERNAL_INTERFACE_DOWN);
	error.info.external_interface_down.ia = ia;
	error.info.external_interface_down.interface = 3;
	cases.push_back({ error, "SCMP error: external interface down, 1-ff00:0:111 interface 3" });

	error = make_error(SCION_SCMP_TYPE_INTERNAL_CONNECTIVITY_DOWN);
	error.info.internal_connectivity_down.ia = ia;
	error.info.internal_connectivity_down.ingress_interface = 2;
	error.info.internal_connectivity_down.egress_interface = 3;
	cases.push_back({ error, "SCMP error: internal connectivity down, 1-ff00:0:111 interfaces 2>3" });

	// An unknown type and an unknown code
	cases.push_back({ make_error(static_cast<scion_scmp_type>(3), 9), "SCMP error: unknown (unknown)" });

	for (const Case &c : cases) {
		char buf[SCION_SCMP_ERROR_STRLEN];
		CHECK(scion_scmp_error_str(&c.error, buf, sizeof(buf)) == 0);
		CHECK(std::strcmp(buf, c.expected) == 0);
	}
}

TEST_CASE("scmp: scmp_error_str_buffer_too_small")
{
	scion_scmp_error error = make_error(SCION_SCMP_TYPE_PACKET_TOO_BIG);
	error.info.packet_too_big.mtu = 1280;
	const char *expected = "SCMP error: packet too big, MTU 1280";

	// The string fits exactly into a buffer that has room for the terminating zero.
	char buf[64];
	CHECK(scion_scmp_error_str(&error, buf, std::strlen(expected) + 1) == 0);
	CHECK(std::strcmp(buf, expected) == 0);

	// Otherwise it is cut off, but still terminated.
	CHECK(scion_scmp_error_str(&error, buf, std::strlen(expected)) == SCION_ERR_BUF_TOO_SMALL);
	CHECK(std::strcmp(buf, "SCMP error: packet too big, MTU 128") == 0);
	CHECK(scion_scmp_error_str(&error, buf, 1) == SCION_ERR_BUF_TOO_SMALL);
	CHECK(std::strcmp(buf, "") == 0);
	CHECK(scion_scmp_error_str(&error, nullptr, 0) == SCION_ERR_BUF_TOO_SMALL);
}

} // namespace
