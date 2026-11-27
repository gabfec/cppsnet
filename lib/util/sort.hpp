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

#include <cstddef>
#include <iterator>
#include <utility>
#include <vector>

namespace scion {

/**
 * Sorts a sequence with the merge sort of csnet (lib/util/list.c), so that elements that compare equal end up in the
 * same order as in the C library. The order of equal elements is NOT stable: when two elements compare as equal, the
 * element of the right half is placed before the element of the left half. Policies and tests depend on this order.
 *
 * @param items The elements to sort.
 * @param compare Returns a negative number if a < b, a positive number if a > b and 0 if they are equal.
 * @param ascending true to sort in ascending, false to sort in descending order.
 *
 * The sequence is split at (n + 1) / 2 (the left half is the larger one), both halves are sorted recursively and then
 * merged: the left front element is taken if compare(left, right) < 0 (ascending) or > 0 (descending), otherwise the
 * right front element is taken.
 */
template <class T, class Compare>
void merge_sort(std::vector<T> &items, Compare &&compare, bool ascending)
{
	const std::size_t n = items.size();
	if (n < 2) {
		return;
	}
	const auto middle = items.begin() + static_cast<std::ptrdiff_t>((n + 1) / 2);
	std::vector<T> left(std::make_move_iterator(items.begin()), std::make_move_iterator(middle));
	std::vector<T> right(std::make_move_iterator(middle), std::make_move_iterator(items.end()));
	merge_sort(left, compare, ascending);
	merge_sort(right, compare, ascending);

	std::size_t l = 0;
	std::size_t r = 0;
	std::size_t out = 0;
	while (l < left.size() && r < right.size()) {
		const int result = compare(left[l], right[r]);
		if ((result < 0 && ascending) || (result > 0 && !ascending)) {
			items[out++] = std::move(left[l++]);
		} else {
			items[out++] = std::move(right[r++]);
		}
	}
	while (l < left.size()) {
		items[out++] = std::move(left[l++]);
	}
	while (r < right.size()) {
		items[out++] = std::move(right[r++]);
	}
}

} // namespace scion
