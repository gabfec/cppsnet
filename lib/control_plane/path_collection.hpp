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

#include <memory>

#include "common/path_collection.hpp"
#include "control_plane/network.hpp"
#include "error.hpp"
#include "scion/scion.h"
#include "scion/scion_path.h"

namespace scion {

/**
 * Fetches the available paths from the local AS to dst from the control service (implements
 * scion_path_collection_fetch()). If dst is the local AS the collection holds one empty path. Otherwise:
 * dst_core_check(), split_segments(), path_segments_lookup() for each needed segment type, build_paths().
 * No policy is applied (the socket does that).
 * Errors: the ones of the functions above.
 */
[[nodiscard]] Result<std::unique_ptr<PathCollection>> path_collection_fetch(
	const Network &network, scion_ia dst, unsigned int opt);

} // namespace scion
