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

#include "data_plane/selector.hpp"

#include "common/path_collection.hpp"
#include "data_plane/path.hpp"
#include "scion/scion_path.h"

namespace scion {

namespace {

struct scion_path *default_select(struct scion_path_collection *paths, const struct scion_path *current, void *ctx)
{
	(void)ctx;

	struct scion_path *first_up = nullptr;
	struct scion_path *first_down = nullptr;
	for (const auto &entry : paths->paths) {
		struct scion_path *path = entry.get();
		if (!scion_path_is_down(path)) {
			if (path == current) {
				return path;
			}
			if (first_up == nullptr) {
				first_up = path;
			}
		} else if (first_down == nullptr || path->down_since < first_down->down_since) {
			first_down = path;
		}
	}

	return first_up != nullptr ? first_up : first_down;
}

const scion_selector kDefaultSelector = { .fn = default_select, .ctx = nullptr };

} // namespace

const scion_selector &default_selector() noexcept
{
	return kDefaultSelector;
}

} // namespace scion
