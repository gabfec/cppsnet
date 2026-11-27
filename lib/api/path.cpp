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

// The C++ API: paths, path collections and path policies.

#include "scion/scion.hpp"

#include <cassert>
#include <memory>
#include <utility>

#include "api/access.hpp"
#include "common/path_collection.hpp"
#include "control_plane/path_metadata.hpp"
#include "control_plane/policy.hpp"
#include "data_plane/path.hpp"

namespace scion::api
{

Ia PathView::source() const noexcept
{
	return Ia(path_->src);
}

Ia PathView::destination() const noexcept
{
	return Ia(path_->dst);
}

bool PathView::is_empty() const noexcept
{
	return path_->path_type == scion::PathType::Empty;
}

std::size_t PathView::hop_count() const noexcept
{
	return scion::path_numhops(*path_);
}

bool PathView::is_down() const noexcept
{
	return path_->down_since != 0;
}

bool PathView::has_metadata() const noexcept
{
	return path_->metadata != nullptr;
}

std::uint32_t PathView::mtu() const noexcept
{
	return path_->metadata != nullptr ? path_->metadata->mtu : 0;
}

std::chrono::sys_seconds PathView::expiry() const noexcept
{
	const std::int64_t expiry = path_->metadata != nullptr ? path_->metadata->expiry : 0;
	return std::chrono::sys_seconds(std::chrono::seconds(expiry));
}

std::vector<Ia> PathView::ases() const
{
	std::vector<Ia> ases;
	if (path_->metadata != nullptr) {
		ases.reserve(path_->metadata->ases.size());
		for (const scion_ia ia : path_->metadata->ases) {
			ases.emplace_back(ia);
		}
	}
	return ases;
}

std::vector<PathInterface> PathView::interfaces() const
{
	std::vector<PathInterface> interfaces;
	if (path_->metadata != nullptr) {
		interfaces.reserve(path_->metadata->interfaces.size());
		for (const scion_path_interface &interface : path_->metadata->interfaces) {
			interfaces.push_back({ .id = interface.id, .ia = Ia(interface.ia) });
		}
	}
	return interfaces;
}

void PathView::print() const
{
	scion::path_print(path_);
}

void PathView::print_metadata() const
{
	scion::path_metadata_print(path_->metadata.get());
}

void Path::Deleter::operator()(::scion_path *path) const noexcept
{
	delete path;
}

Result<Path> Path::create()
{
	auto path = scion::path_create();
	if (!path) {
		return unexpected_error(path.error());
	}
	return Path(std::unique_ptr<::scion_path, Deleter>(path->release()));
}

PathView Path::view() const noexcept
{
	return detail::Access::view(path_.get());
}

Result<void> Path::reverse()
{
	return to_result(scion::path_reverse(*path_));
}

Result<void> Path::set_router_alert(std::size_t interface_index)
{
	return to_result(scion::path_set_router_alert(*path_, interface_index));
}

PathCollection::PathCollection(PathCollection &&other) noexcept
	: paths_(std::exchange(other.paths_, nullptr)), owned_(std::exchange(other.owned_, false))
{
}

PathCollection &PathCollection::operator=(PathCollection &&other) noexcept
{
	if (this != &other) {
		if (owned_) {
			delete paths_;
		}
		paths_ = std::exchange(other.paths_, nullptr);
		owned_ = std::exchange(other.owned_, false);
	}
	return *this;
}

PathCollection::~PathCollection()
{
	if (owned_) {
		delete paths_;
	}
}

std::size_t PathCollection::size() const noexcept
{
	return paths_ != nullptr ? paths_->paths.size() : 0;
}

PathView PathCollection::operator[](std::size_t index) const noexcept
{
	assert(index < size());
	return detail::Access::view(paths_->paths[index].get());
}

std::optional<PathView> PathCollection::front() const noexcept
{
	if (empty()) {
		return std::nullopt;
	}
	return (*this)[0];
}

std::optional<PathView> PathCollection::find(const Predicate &predicate) const
{
	for (const PathView path : *this) {
		if (predicate(path)) {
			return path;
		}
	}
	return std::nullopt;
}

std::optional<Path> PathCollection::pop_front()
{
	if (empty()) {
		return std::nullopt;
	}
	std::unique_ptr<scion::Path> first = std::move(paths_->paths.front());
	paths_->paths.erase(paths_->paths.begin());
	return detail::Access::own(first.release());
}

void PathCollection::filter(const Predicate &keep)
{
	if (paths_ == nullptr) {
		return;
	}
	scion::path_collection_filter(*paths_, [&keep](scion::Path &path) { return keep(detail::Access::view(&path)); });
}

void PathCollection::sort(const Less &less)
{
	if (paths_ == nullptr) {
		return;
	}
	scion::path_collection_sort(
		*paths_,
		[&less](scion::Path &a, scion::Path &b) {
			const PathView view_a = detail::Access::view(&a);
			const PathView view_b = detail::Access::view(&b);
			if (less(view_a, view_b)) {
				return -1;
			}
			return less(view_b, view_a) ? 1 : 0;
		},
		/* ascending: */ true);
}

void PathCollection::print() const
{
	if (paths_ != nullptr) {
		scion::path_collection_print(*paths_);
	}
}

namespace
{

// The policies of the library work on the paths of the library
template <class Fn> Policy library_policy(Fn fn)
{
	return [fn](PathCollection &paths) {
		if (::scion_path_collection *native = detail::Access::native(paths); native != nullptr) {
			fn(*native);
		}
	};
}

void call_api_policy(::scion_path_collection *paths, void *ctx)
{
	PathCollection borrowed = detail::Access::borrow(paths);
	(*static_cast<const Policy *>(ctx))(borrowed);
}

void call_default_policy(::scion_path_collection *paths, void *)
{
	scion::policy_least_hops(*paths);
}

} // namespace

scion_policy detail::Access::c_policy(const Policy &policy) noexcept
{
	if (!policy) {
		return { .fn = call_default_policy, .ctx = nullptr };
	}
	return { .fn = call_api_policy, .ctx = const_cast<Policy *>(&policy) };
}

namespace policy
{

Policy least_hops()
{
	return library_policy([](scion::PathCollection &paths) { scion::policy_least_hops(paths); });
}

Policy highest_mtu()
{
	return library_policy([](scion::PathCollection &paths) { scion::policy_highest_mtu(paths); });
}

Policy lowest_latency()
{
	return library_policy([](scion::PathCollection &paths) { scion::policy_lowest_latency(paths); });
}

Policy highest_bandwidth()
{
	return library_policy([](scion::PathCollection &paths) { scion::policy_highest_bandwidth(paths); });
}

Policy min_mtu(std::uint32_t mtu)
{
	return library_policy([mtu](scion::PathCollection &paths) { scion::policy_min_mtu(paths, mtu); });
}

} // namespace policy

} // namespace scion::api
