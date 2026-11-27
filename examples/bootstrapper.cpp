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

#include <cstdio>
#include <cstdlib>

#include <scion/scion.hpp>

using scion::api::Topology;

int main()
{
	std::printf("\nHello SCION on Linux\n\n");

	const char *topology_path = "bootstrapped_topology.json";
	if (!scion::api::bootstrap(topology_path)) {
		std::printf("Error: bootstrapping failed\n");
		return EXIT_FAILURE;
	}

	auto topology = Topology::from_file(topology_path);
	if (!topology) {
		std::printf("Error: failed to load topology from file\n");
		return EXIT_FAILURE;
	}
	std::printf("The local IA is: %s\n", topology->local_ia().to_string().c_str());

	std::printf("Done\n");

	return EXIT_SUCCESS;
}
