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
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <utility>

#include <scion/scion.hpp>

using scion::api::Ia;
using scion::api::Network;
using scion::api::Topology;

int main(int argc, char *argv[])
{
	// An https endhost API is verified with the CA certificates of the system, or of the PEM file of --ca
	const char *ca_file = nullptr;
	if (argc > 2 && std::strcmp(argv[1], "--ca") == 0) {
		ca_file = argv[2];
		argv[2] = argv[0];
		argv += 2;
		argc -= 2;
	}

	if (argc < 3) {
		std::printf(
			"Usage: %s [--ca <CA file>] <URL of the endhost API> <destination ISD-AS> [<TRC directory>]\n", argv[0]);
		std::printf("The URL is https://<host>[:<port>][/<prefix>] or http://<host>[:<port>][/<prefix>].\n");
		return EXIT_FAILURE;
	}

	auto dst_ia = Ia::parse(argv[2]);
	if (!dst_ia) {
		std::printf("ERROR: Invalid destination ISD-AS: %s\n", argv[2]);
		return EXIT_FAILURE;
	}

	// The endhost API tells the topology the routers of the local AS, and the network fetches the paths from it
	auto topology = ca_file == nullptr ? Topology::from_endhost_api(argv[1])
									   : Topology::from_endhost_api(argv[1], Ia(), ca_file);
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
	if (argc > 3) {
		if (auto loaded = network->load_trcs(argv[3]); !loaded) {
			std::printf("ERROR: Loading the TRCs failed with error code: %d\n", std::to_underlying(loaded.error()));
			return EXIT_FAILURE;
		}
	}

	auto paths = network->fetch_paths(*dst_ia, { .debug = true });
	if (!paths) {
		std::printf("ERROR: Failed to fetch paths with error code: %d\n", std::to_underlying(paths.error()));
		return EXIT_FAILURE;
	}

	std::printf("\nPath lookup from %s to %s\n", network->local_ia().to_string().c_str(), dst_ia->to_string().c_str());
	paths->print();

	return EXIT_SUCCESS;
}
