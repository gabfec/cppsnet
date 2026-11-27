// Copyright 2024 ETH Zurich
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
#include <protobuf-c/protobuf-c.h>

namespace scion {

/** Frees a message that was unpacked by protobuf-c. */
template <class T, void (*Free)(T *, ProtobufCAllocator *)>
struct Unpacked {
	void operator()(T *message) const
	{
		Free(message, nullptr);
	}
};

/** A message that protobuf-c unpacked, freed with its free function: Message<T, free_unpacked>. */
template <class T, void (*Free)(T *, ProtobufCAllocator *)>
using Message = std::unique_ptr<T, Unpacked<T, Free>>;

} // namespace scion
