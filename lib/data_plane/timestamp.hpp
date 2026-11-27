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

#include <ctime>

#include "data_plane/socket.hpp"
#include "error.hpp"
#include "scion/scion_timestamp.h"

namespace scion {

// The functions behind the public functions of include/scion/scion_timestamp.h (scion_timestamp_set_level,
// scion_timestamp_get_rx, scion_timestamp_get_tx, scion_set_hwtimestamping) and of the C++ API. On Linux they use the
// kernel timestamps (SO_TIMESTAMPING, the error queue); on the other platforms only SCION_TIMESTAMP_USER works and
// the other levels fail with SCION_ERR_NOT_SUPPORTED.

/** Sets the level of the timestamps the kernel provides for the packets of a socket (scion_timestamp_set_level()). */
[[nodiscard]] Error timestamp_set_level(Socket &socket, scion_timestamp_level level);

/** Gets the timestamp of a packet received with socket_recvmsg() (scion_timestamp_get_rx()). */
[[nodiscard]] Error timestamp_get_rx(Socket &socket, const msghdr &msg, scion_timestamp &timestamp);

/** Gets the timestamp of the packet that was sent last on a socket (scion_timestamp_get_tx()). */
[[nodiscard]] Error timestamp_get_tx(Socket &socket, scion_timestamp &timestamp, int timeout_ms);

/** Enables or disables hardware timestamping for a network interface (scion_set_hwtimestamping()). */
[[nodiscard]] Error set_hwtimestamping(const char *ifname, bool enable);

/**
 * Updates what the library knows about the timestamping of a socket after the socket option SO_TIMESTAMPING was set
 * with scion_setsockopt(): stores the flags and, if the numbering of the sent packets is switched on or off, drains
 * the error queue and resets the packet ids.
 */
void timestamp_flags_changed(Socket &socket, int flags);

/**
 * Records the time before a packet was sent on the socket and, if the kernel gives the packets ids, the id the packet
 * will get.
 */
void timestamp_record_sent(Socket &socket, const timespec &time);

} // namespace scion
