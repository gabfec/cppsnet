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
#pragma once

#include <cstdint>
#include <ctime>

namespace scion {

/**
 * What a socket knows about the timestamps of the kernel (struct scion_socket_timestamps of csnet). It is a member of
 * the socket, in its own header because the socket header needs the definition and timestamp.hpp needs the socket.
 */
struct TimestampState {
	/** The value of the socket option SO_TIMESTAMPING, which says how the kernel timestamps the packets. */
	int flags = 0;
	/** The id the kernel gives to the next sent packet. */
	std::uint32_t next_id = 0;
	/** The packet that was sent last. */
	struct LastSent {
		bool is_set = false;
		/** The time taken in user space just before the packet was sent. */
		timespec user_time{};
		/** The id the kernel gave to the packet to match it to its timestamp, only if the kernel gives ids. */
		bool has_id = false;
		std::uint32_t id = 0;
		/** The timestamps of the kernel, once they were read from the error queue. */
		bool is_read = false;
		timespec kernel_time{};
		timespec hardware_time{};
	} last_sent;
};

} // namespace scion
