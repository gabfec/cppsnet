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

#include <cstdint>
#include <cstring>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#ifdef __linux__
#include <linux/errqueue.h>
#include <linux/net_tstamp.h>
#endif

#include "data_plane/socket_fixture.hpp"
#include "scion/scion.h"
#include "scion/scion_timestamp.h"
#include "testing.hpp"

namespace {

sockaddr *as_sockaddr(void *addr)
{
	return static_cast<sockaddr *>(addr);
}

#ifdef __linux__
// A buffer for the control message with the timestamps of the kernel. The union gives it the alignment of a control
// message header, which a plain char array does not guarantee.
union ControlBuffer {
	char buf[CMSG_SPACE(sizeof(struct scm_timestamping))];
	cmsghdr align;
};
#endif

// Sends a packet from one socket to another and receives it with the control messages. The message is returned with
// its control buffer in the given storage.
void send_and_receive(SocketFixture &fixture, scion::Socket *sender, scion::Socket *receiver, msghdr *msg, iovec *iov,
	char *buf, std::size_t buf_len, char *control, std::size_t control_len)
{
	sockaddr_in receiver_addr = bound_address(receiver);
	REQUIRE(scion_sendto(sender, "x", 1, 0, as_sockaddr(&receiver_addr), sizeof(receiver_addr), fixture.local_ia(),
				nullptr)
			== 1);

	*iov = iovec{};
	iov->iov_base = buf;
	iov->iov_len = buf_len;
	*msg = msghdr{};
	msg->msg_iov = iov;
	msg->msg_iovlen = 1;
	msg->msg_control = control;
	msg->msg_controllen = control_len;
	REQUIRE(scion_recvmsg(receiver, msg, 0, nullptr, nullptr) == 1);
}

timespec current_time()
{
	timespec now;
	REQUIRE(clock_gettime(CLOCK_REALTIME, &now) == 0);
	return now;
}

bool is_not_before(const timespec &time, const timespec &other)
{
	return time.tv_sec > other.tv_sec || (time.tv_sec == other.tv_sec && time.tv_nsec >= other.tv_nsec);
}

// Checks that a timestamp was taken between two readings of the clock.
void check_taken_between(const timespec &time, const timespec &before, const timespec &after)
{
	CHECK(is_not_before(time, before));
	CHECK(is_not_before(after, time));
}

void send_packet(SocketFixture &fixture, scion::Socket *sender, scion::Socket *receiver)
{
	sockaddr_in receiver_addr = bound_address(receiver);
	REQUIRE(scion_sendto(sender, "x", 1, 0, as_sockaddr(&receiver_addr), sizeof(receiver_addr), fixture.local_ia(),
				nullptr)
			== 1);
}

TEST_CASE_FIXTURE(SocketFixture, "timestamp: receive_timestamp_without_the_kernel")
{
	scion::Socket *sender = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	scion::Socket *receiver = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(sender);
	bind_loopback(receiver);
	set_receive_timeout(receiver, 1000);

	msghdr msg;
	iovec iov;
	char buf[16];
	timespec before = current_time();
	send_and_receive(*this, sender, receiver, &msg, &iov, buf, sizeof(buf), nullptr, 0);

	// The kernel did not provide a timestamp, so the time is taken in user space.
	scion_timestamp timestamp;
	CHECK(scion_timestamp_get_rx(receiver, &msg, &timestamp) == 0);
	timespec after = current_time();
	CHECK(timestamp.level == SCION_TIMESTAMP_USER);
	check_taken_between(timestamp.time, before, after);
}

TEST_CASE_FIXTURE(SocketFixture, "timestamp: transmit_timestamp_without_the_kernel")
{
	scion::Socket *sender = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	scion::Socket *receiver = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(sender);
	bind_loopback(receiver);

	timespec before = current_time();
	send_packet(*this, sender, receiver);

	// The time is the one just before sending.
	scion_timestamp timestamp;
	CHECK(scion_timestamp_get_tx(sender, &timestamp, 1000) == 0);
	timespec after = current_time();
	CHECK(timestamp.level == SCION_TIMESTAMP_USER);
	check_taken_between(timestamp.time, before, after);
}

#ifdef __linux__
TEST_CASE_FIXTURE(SocketFixture, "timestamp: receive_timestamp_of_the_kernel")
{
	scion::Socket *sender = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	scion::Socket *receiver = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(sender);
	bind_loopback(receiver);
	set_receive_timeout(receiver, 1000);

	int timestamping = SOF_TIMESTAMPING_SOFTWARE | SOF_TIMESTAMPING_RX_SOFTWARE;
	CHECK(scion_setsockopt(receiver, SOL_SOCKET, SO_TIMESTAMPING, &timestamping, sizeof(timestamping)) == 0);
	wait_for_kernel_timestamping();

	msghdr msg;
	iovec iov;
	char buf[16];
	ControlBuffer control;
	timespec before = current_time();
	send_and_receive(*this, sender, receiver, &msg, &iov, buf, sizeof(buf), control.buf, sizeof(control.buf));

	scion_timestamp timestamp;
	CHECK(scion_timestamp_get_rx(receiver, &msg, &timestamp) == 0);
	timespec after = current_time();
	CHECK(timestamp.level == SCION_TIMESTAMP_KERNEL);
	check_taken_between(timestamp.time, before, after);
}

TEST_CASE_FIXTURE(SocketFixture, "timestamp: receive_timestamp_of_the_hardware_flags")
{
	scion::Socket *sender = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	scion::Socket *receiver = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(sender);
	bind_loopback(receiver);
	set_receive_timeout(receiver, 1000);

	// The kernel accepts the flags without a network card that supports them, and still gives the system clock.
	int timestamping = SOF_TIMESTAMPING_SOFTWARE | SOF_TIMESTAMPING_RX_SOFTWARE | SOF_TIMESTAMPING_RAW_HARDWARE
					   | SOF_TIMESTAMPING_RX_HARDWARE;
	CHECK(scion_setsockopt(receiver, SOL_SOCKET, SO_TIMESTAMPING, &timestamping, sizeof(timestamping)) == 0);
	wait_for_kernel_timestamping();

	msghdr msg;
	iovec iov;
	char buf[16];
	ControlBuffer control;
	send_and_receive(*this, sender, receiver, &msg, &iov, buf, sizeof(buf), control.buf, sizeof(control.buf));

	scion_timestamp timestamp;
	CHECK(scion_timestamp_get_rx(receiver, &msg, &timestamp) == 0);
	CHECK(timestamp.level == SCION_TIMESTAMP_KERNEL);
}

// The flags to timestamp the sent packets with the clock of the system, and to number them.
constexpr int kTransmitTimestamping = SOF_TIMESTAMPING_SOFTWARE | SOF_TIMESTAMPING_TX_SOFTWARE | SOF_TIMESTAMPING_OPT_ID;

void set_timestamping(scion::Socket *sock, int flags)
{
	CHECK(scion_setsockopt(sock, SOL_SOCKET, SO_TIMESTAMPING, &flags, sizeof(flags)) == 0);
}

TEST_CASE_FIXTURE(SocketFixture, "timestamp: transmit_timestamp_of_the_kernel")
{
	scion::Socket *sender = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	scion::Socket *receiver = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(sender);
	bind_loopback(receiver);
	set_timestamping(sender, kTransmitTimestamping);

	scion_timestamp timestamp;
	CHECK(scion_timestamp_get_tx(sender, &timestamp, 0) == SCION_ERR_NO_TIMESTAMP);

	timespec before = current_time();
	send_packet(*this, sender, receiver);

	CHECK(scion_timestamp_get_tx(sender, &timestamp, 1000) == 0);
	timespec after = current_time();
	CHECK(timestamp.level == SCION_TIMESTAMP_KERNEL);
	check_taken_between(timestamp.time, before, after);

	// The timestamp can be asked for again.
	scion_timestamp again;
	CHECK(scion_timestamp_get_tx(sender, &again, 0) == 0);
	CHECK(again.level == SCION_TIMESTAMP_KERNEL);
	CHECK(std::memcmp(&again.time, &timestamp.time, sizeof(again.time)) == 0);
}

TEST_CASE_FIXTURE(SocketFixture, "timestamp: transmit_timestamp_is_of_the_last_packet")
{
	scion::Socket *sender = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	scion::Socket *receiver = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(sender);
	bind_loopback(receiver);
	set_timestamping(sender, kTransmitTimestamping);

	// The timestamps of the first two packets are never read.
	send_packet(*this, sender, receiver);
	send_packet(*this, sender, receiver);

	timespec before = current_time();
	send_packet(*this, sender, receiver);

	scion_timestamp timestamp;
	CHECK(scion_timestamp_get_tx(sender, &timestamp, 1000) == 0);
	CHECK(timestamp.level == SCION_TIMESTAMP_KERNEL);
	CHECK(is_not_before(timestamp.time, before));
}

TEST_CASE_FIXTURE(SocketFixture, "timestamp: transmit_timestamp_option_change")
{
	scion::Socket *sender = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	scion::Socket *receiver = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(sender);
	bind_loopback(receiver);
	set_timestamping(sender, kTransmitTimestamping);

	send_packet(*this, sender, receiver);
	send_packet(*this, sender, receiver);

	// The kernel keeps numbering the packets, as the numbering stays switched on.
	set_timestamping(sender, kTransmitTimestamping | SOF_TIMESTAMPING_RX_SOFTWARE);

	timespec before = current_time();
	send_packet(*this, sender, receiver);

	scion_timestamp timestamp;
	CHECK(scion_timestamp_get_tx(sender, &timestamp, 1000) == 0);
	CHECK(timestamp.level == SCION_TIMESTAMP_KERNEL);
	CHECK(is_not_before(timestamp.time, before));
}

TEST_CASE_FIXTURE(SocketFixture, "timestamp: transmit_timestamp_numbering_reset")
{
	scion::Socket *sender = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	scion::Socket *receiver = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(sender);
	bind_loopback(receiver);

	set_timestamping(sender, kTransmitTimestamping);
	send_packet(*this, sender, receiver);
	(void)usleep(50 * 1000);

	// The kernel numbers the packets from zero again, the timestamp of the old packet must not be taken for the new.
	set_timestamping(sender, 0);
	set_timestamping(sender, kTransmitTimestamping);
	timespec before = current_time();
	send_packet(*this, sender, receiver);

	scion_timestamp timestamp;
	CHECK(scion_timestamp_get_tx(sender, &timestamp, 1000) == 0);
	CHECK(timestamp.level == SCION_TIMESTAMP_KERNEL);
	CHECK(is_not_before(timestamp.time, before));
}

TEST_CASE_FIXTURE(SocketFixture, "timestamp: transmit_timestamp_needs_the_numbering")
{
	scion::Socket *sender = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	scion::Socket *receiver = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(sender);
	bind_loopback(receiver);
	set_timestamping(sender, SOF_TIMESTAMPING_SOFTWARE | SOF_TIMESTAMPING_TX_SOFTWARE);
	send_packet(*this, sender, receiver);

	scion_timestamp timestamp;
	CHECK(scion_timestamp_get_tx(sender, &timestamp, 100) == SCION_ERR_SOCK_OPT_INVALID);
}

TEST_CASE_FIXTURE(SocketFixture, "timestamp: timestamping_option_can_be_read_back")
{
	scion::Socket *sock = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);

	set_timestamping(sock, kTransmitTimestamping);

	int flags = 0;
	socklen_t flags_len = sizeof(flags);
	CHECK(scion_getsockopt(sock, SOL_SOCKET, SO_TIMESTAMPING, &flags, &flags_len) == 0);
	CHECK(flags == kTransmitTimestamping);
}

TEST_CASE_FIXTURE(SocketFixture, "timestamp: timestamp_level_sets_the_option")
{
	scion::Socket *sock = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);

	// Each level replaces the previous one.
	const int kernel_flags = kTransmitTimestamping | SOF_TIMESTAMPING_RX_SOFTWARE | SOF_TIMESTAMPING_OPT_TSONLY;
	const int hardware_flags = static_cast<int>(static_cast<unsigned int>(kernel_flags) | SOF_TIMESTAMPING_RAW_HARDWARE
												| SOF_TIMESTAMPING_RX_HARDWARE | SOF_TIMESTAMPING_TX_HARDWARE);
	struct Case {
		scion_timestamp_level level;
		int flags;
	};
	const Case cases[] = {
		{ SCION_TIMESTAMP_HARDWARE, hardware_flags },
		{ SCION_TIMESTAMP_KERNEL, kernel_flags },
		{ SCION_TIMESTAMP_USER, 0 },
	};

	for (const Case &c : cases) {
		CHECK(scion_timestamp_set_level(sock, c.level) == 0);

		int flags = -1;
		socklen_t flags_len = sizeof(flags);
		CHECK(scion_getsockopt(sock, SOL_SOCKET, SO_TIMESTAMPING, &flags, &flags_len) == 0);
		CHECK(flags == c.flags);
	}
}

TEST_CASE_FIXTURE(SocketFixture, "timestamp: timestamp_level_kernel")
{
	scion::Socket *sender = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	scion::Socket *receiver = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(sender);
	bind_loopback(receiver);
	set_receive_timeout(receiver, 1000);
	CHECK(scion_timestamp_set_level(sender, SCION_TIMESTAMP_KERNEL) == 0);
	CHECK(scion_timestamp_set_level(receiver, SCION_TIMESTAMP_KERNEL) == 0);
	wait_for_kernel_timestamping();

	msghdr msg;
	iovec iov;
	char buf[16];
	ControlBuffer control;
	send_and_receive(*this, sender, receiver, &msg, &iov, buf, sizeof(buf), control.buf, sizeof(control.buf));

	scion_timestamp timestamp;
	CHECK(scion_timestamp_get_rx(receiver, &msg, &timestamp) == 0);
	CHECK(timestamp.level == SCION_TIMESTAMP_KERNEL);
	CHECK(scion_timestamp_get_tx(sender, &timestamp, 1000) == 0);
	CHECK(timestamp.level == SCION_TIMESTAMP_KERNEL);
}

// Makes a message with a control message that holds the given timestamps of the kernel.
void make_timestamp_message(msghdr *msg, ControlBuffer *control, timespec kernel_time, timespec hardware_time)
{
	scm_timestamping timestamps{};
	timestamps.ts[0] = kernel_time;
	timestamps.ts[2] = hardware_time;
	*msg = msghdr{};
	msg->msg_control = control->buf;
	msg->msg_controllen = sizeof(control->buf);

	cmsghdr *cmsg = CMSG_FIRSTHDR(msg);
	cmsg->cmsg_level = SOL_SOCKET;
	cmsg->cmsg_type = SCM_TIMESTAMPING;
	cmsg->cmsg_len = CMSG_LEN(sizeof(timestamps));
	std::memcpy(CMSG_DATA(cmsg), &timestamps, sizeof(timestamps));
}

TEST_CASE_FIXTURE(SocketFixture, "timestamp: receive_timestamp_level_limit")
{
	scion::Socket *sock = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);

	const timespec kernel_time = { 100, 1 };
	const timespec hardware_time = { 200, 2 };
	const timespec none = { 0, 0 };
	struct Case {
		scion_timestamp_level level;
		timespec kernel_time;
		timespec hardware_time;
		scion_timestamp_level expected;
	};
	const Case cases[] = {
		{ SCION_TIMESTAMP_HARDWARE, kernel_time, hardware_time, SCION_TIMESTAMP_HARDWARE },
		{ SCION_TIMESTAMP_KERNEL, kernel_time, hardware_time, SCION_TIMESTAMP_KERNEL },
		{ SCION_TIMESTAMP_USER, kernel_time, hardware_time, SCION_TIMESTAMP_USER },
		// The best timestamp is missing.
		{ SCION_TIMESTAMP_HARDWARE, kernel_time, none, SCION_TIMESTAMP_KERNEL },
		// The only timestamp is above the level.
		{ SCION_TIMESTAMP_KERNEL, none, hardware_time, SCION_TIMESTAMP_USER },
	};

	for (const Case &c : cases) {
		CHECK(scion_timestamp_set_level(sock, c.level) == 0);

		msghdr msg;
		ControlBuffer control;
		make_timestamp_message(&msg, &control, c.kernel_time, c.hardware_time);

		scion_timestamp timestamp;
		CHECK(scion_timestamp_get_rx(sock, &msg, &timestamp) == 0);
		CHECK(timestamp.level == c.expected);
		if (c.expected == SCION_TIMESTAMP_HARDWARE) {
			CHECK(std::memcmp(&timestamp.time, &hardware_time, sizeof(hardware_time)) == 0);
		} else if (c.expected == SCION_TIMESTAMP_KERNEL) {
			CHECK(std::memcmp(&timestamp.time, &kernel_time, sizeof(kernel_time)) == 0);
		}
	}
}

TEST_CASE_FIXTURE(SocketFixture, "timestamp: timestamp_level_user")
{
	scion::Socket *sender = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	scion::Socket *receiver = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(sender);
	bind_loopback(receiver);
	set_receive_timeout(receiver, 1000);

	// The kernel does not provide timestamps after they were switched off.
	CHECK(scion_timestamp_set_level(sender, SCION_TIMESTAMP_KERNEL) == 0);
	CHECK(scion_timestamp_set_level(receiver, SCION_TIMESTAMP_KERNEL) == 0);
	CHECK(scion_timestamp_set_level(sender, SCION_TIMESTAMP_USER) == 0);
	CHECK(scion_timestamp_set_level(receiver, SCION_TIMESTAMP_USER) == 0);
	wait_for_kernel_timestamping();

	msghdr msg;
	iovec iov;
	char buf[16];
	ControlBuffer control;
	send_and_receive(*this, sender, receiver, &msg, &iov, buf, sizeof(buf), control.buf, sizeof(control.buf));

	scion_timestamp timestamp;
	CHECK(scion_timestamp_get_rx(receiver, &msg, &timestamp) == 0);
	CHECK(timestamp.level == SCION_TIMESTAMP_USER);
	CHECK(scion_timestamp_get_tx(sender, &timestamp, 1000) == 0);
	CHECK(timestamp.level == SCION_TIMESTAMP_USER);
}

TEST_CASE("timestamp: hardware_timestamping_of_an_invalid_interface")
{
	// A name the kernel cannot have
	CHECK(scion_set_hwtimestamping("", true) == SCION_ERR_ADDR_NOT_AVAILABLE);
	CHECK(scion_set_hwtimestamping("an-interface-name-that-is-too-long", true) == SCION_ERR_ADDR_NOT_AVAILABLE);

	// Without the privilege to administer the network the kernel refuses before it looks for the interface.
	int ret = scion_set_hwtimestamping("no-such-if0", true);
	CHECK((ret == SCION_ERR_ADDR_NOT_AVAILABLE || ret == SCION_ERR_PERMISSION_DENIED));
}

TEST_CASE("timestamp: hardware_timestamping_of_the_loopback_interface")
{
	// The loopback interface has no hardware to take timestamps.
	int ret = scion_set_hwtimestamping("lo", true);
	CHECK((ret == SCION_ERR_NOT_SUPPORTED || ret == SCION_ERR_PERMISSION_DENIED));
}
#endif

#ifndef __linux__
TEST_CASE("timestamp: hardware_timestamping_is_not_supported")
{
	CHECK(scion_set_hwtimestamping("lo0", true) == SCION_ERR_NOT_SUPPORTED);
}

TEST_CASE_FIXTURE(SocketFixture, "timestamp: timestamp_level_is_not_supported")
{
	scion::Socket *sock = open_socket(SCION_SOCK_DGRAM, SCION_PROTO_UDP);

	CHECK(scion_timestamp_set_level(sock, SCION_TIMESTAMP_USER) == 0);
	CHECK(scion_timestamp_set_level(sock, SCION_TIMESTAMP_KERNEL) == SCION_ERR_NOT_SUPPORTED);
	CHECK(scion_timestamp_set_level(sock, SCION_TIMESTAMP_HARDWARE) == SCION_ERR_NOT_SUPPORTED);
}
#endif

} // namespace
