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

#include "scion/scion_selector.h"

namespace scion {

/**
 * The selector a socket uses unless the program sets another one: it keeps using the current path for as long as
 * possible. If the current path is down, it uses the first path of the collection that is not down. If all paths are
 * down, it uses the path that went down first (smallest down_since). With no paths it returns nullptr. A current path
 * that is no longer in the collection is replaced like a path that is down.
 */
[[nodiscard]] const scion_selector &default_selector() noexcept;

} // namespace scion
