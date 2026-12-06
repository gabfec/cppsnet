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

#include "error.hpp"

namespace scion {

/**
 * Bootstraps the end host: locates the discovery server of the local network with DNS (SRV, DNS-SD PTR and NAPTR
 * records, in this order) and downloads the topology file from it with HTTP (libcurl), then writes it to
 * topology_path. Implements scion_bootstrap(). Not part of the ESP32 build (there is neither DNS resolver nor libcurl),
 * as in csnet. Errors: SCION_ERR_BOOTSTRAPPING_FAIL and the codes of the file functions.
 */
[[nodiscard]] Error bootstrap(const char *topology_path);

} // namespace scion
