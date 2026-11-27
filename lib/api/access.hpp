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

// The internals of the C++ API (scion/scion.hpp, scion/quic.hpp): access to the types of the library behind its
// classes, and the conversions of the errors.

#pragma once

#include <expected>
#include <utility>

#include "scion/scion.h"
#include "scion/scion.hpp"
#include "scion/scion_policy.h"

namespace scion::api
{

/** The error of a negative error code of the library. */
[[nodiscard]] inline Error to_error(int code) noexcept
{
	return static_cast<Error>(code);
}

/** The failure of a Result with an error code of the library. */
[[nodiscard]] inline std::unexpected<Error> unexpected_error(int code) noexcept
{
	return std::unexpected<Error>(to_error(code));
}

/** The Result of a function of the library that returns 0 or a negative error code. */
[[nodiscard]] inline Result<void> to_result(int code) noexcept
{
	if (code != 0) {
		return unexpected_error(code);
	}
	return {};
}

namespace detail
{

/** Access to the private members of the classes of the API, for the implementation of the API. */
struct Access {
	[[nodiscard]] static const ::scion_topology &native(const Topology &topology) noexcept
	{
		return *topology.topology_;
	}

	[[nodiscard]] static const struct ::scion_network &native(const Network &network) noexcept
	{
		return *network.network_;
	}

	[[nodiscard]] static ::scion_path *native(PathView path) noexcept
	{
		return path.path_;
	}

	[[nodiscard]] static ::scion_path_collection *native(const PathCollection &paths) noexcept
	{
		return paths.paths_;
	}

	[[nodiscard]] static PathView view(::scion_path *path) noexcept
	{
		return PathView(path);
	}

	/** A collection that owns the paths. */
	[[nodiscard]] static PathCollection own(::scion_path_collection *paths) noexcept
	{
		return PathCollection(paths, /* owned: */ true);
	}

	/** A path that owns a path of the library. */
	[[nodiscard]] static Path own(::scion_path *path) noexcept
	{
		return Path(std::unique_ptr<::scion_path, Path::Deleter>(path));
	}

	/** A collection that refers to the paths of the library without owning them. */
	[[nodiscard]] static PathCollection borrow(::scion_path_collection *paths) noexcept
	{
		return PathCollection(paths, /* owned: */ false);
	}

	/**
	 * The policy of the C API that calls a policy of the C++ API, which must outlive it. An empty policy is the default
	 * policy (least hops).
	 */
	[[nodiscard]] static scion_policy c_policy(const Policy &policy) noexcept;
};

} // namespace detail

} // namespace scion::api
