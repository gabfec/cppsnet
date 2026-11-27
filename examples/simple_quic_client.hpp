// Copyright 2025 ETH Zurich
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

#include <string>

#include <scion/quic.hpp>

// Connects to the server (2-ff00:0:222, [fd00:f00d:cafe::7f00:55]:31003), sends "Hello QUIC", finishes the stream and
// prints the answer. The ALPN is set to "hello-quic", the rest of the configuration (CA, server name, local address,
// debug) is used as given. Returns whether the server answered.
bool simple_quic_client(const std::string &topology_path, scion::api::quic::Config config);
