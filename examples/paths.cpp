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

#include <cstdio>
#include <cstdlib>
#include <utility>

#include <scion/scion.hpp>

using scion::api::Ia;
using scion::api::Network;
using scion::api::Topology;

int main(int argc, char *argv[])
{
	std::printf("\nHello SCION on Linux\n");

	auto topology = Topology::from_file("../topology/topology.json");
	if (!topology) {
		std::printf("ERROR: Topology init failed with error code: %d\n", std::to_underlying(topology.error()));
		return EXIT_FAILURE;
	}

	auto network = Network::create(std::move(*topology));
	if (!network) {
		std::printf("ERROR: Network init failed with error code: %d\n", std::to_underlying(network.error()));
		return EXIT_FAILURE;
	}

	// With the TRCs of a directory, the network verifies the paths and leaves out those that cannot be verified
	if (argc > 1) {
		if (auto loaded = network->load_trcs(argv[1]); !loaded) {
			std::printf("ERROR: Loading the TRCs failed with error code: %d\n", std::to_underlying(loaded.error()));
			return EXIT_FAILURE;
		}
	}

	// ### Showpaths  Example ###
	const Ia dst_ia(0x2ff0000000222);

	auto paths = network->fetch_paths(dst_ia, { .debug = true });
	if (!paths) {
		std::printf("ERROR: Failed to fetch paths with error code: %d\n", std::to_underlying(paths.error()));
		return EXIT_FAILURE;
	}

	std::printf("\nPath lookup from %s to %s\n", network->local_ia().to_string().c_str(), dst_ia.to_string().c_str());
	paths->print();

	std::printf("\nDone.\n");

	return EXIT_SUCCESS;
}
