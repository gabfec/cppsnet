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

// The program of the QUIC client example (simple_quic_client.cpp): parses the options and runs the client.

#include <array>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <optional>
#include <string>
#include <unistd.h>
#include <utility>

#include <scion/quic.hpp>

#include "simple_quic_client.hpp"

using scion::api::quic::Config;

namespace
{

constexpr const char *kTopologyPath = "../topology/topology.json";

std::optional<std::string> read_file(const char *path)
{
	const std::unique_ptr<std::FILE, int (*)(std::FILE *)> file(std::fopen(path, "rb"), &std::fclose);
	if (file == nullptr) {
		return std::nullopt;
	}

	std::string data;
	std::array<char, 4096> chunk;
	std::size_t len;
	while ((len = std::fread(chunk.data(), 1, chunk.size(), file.get())) > 0) {
		data.append(chunk.data(), len);
	}
	if (std::ferror(file.get()) != 0) {
		return std::nullopt;
	}
	return data;
}

} // namespace

int main(int argc, char **argv)
{
	std::string topology_path = kTopologyPath;
	Config config;
	int opt;

	while ((opt = getopt(argc, argv, "t:c:s:d")) != -1) {
		switch (opt) {
		case 't': // topology.json of the local AS
			topology_path = optarg;
			break;
		case 'c': { // verify the server with these CA certificates (PEM)
			auto ca = read_file(optarg);
			if (!ca) {
				std::fprintf(stderr, "could not read %s\n", optarg);
				return EXIT_FAILURE;
			}
			config.ca_pem = std::move(*ca);
			break;
		}
		case 's': // server name (SNI), checked against the certificate with -c
			config.server_name = optarg;
			break;
		case 'd': // QUIC packet log
			config.debug = true;
			break;
		default:
			std::fprintf(stderr, "Usage: %s [-t topology.json] [-c ca.pem] [-s server_name] [-d]\n", argv[0]);
			return EXIT_FAILURE;
		}
	}

	return simple_quic_client(topology_path, std::move(config)) ? EXIT_SUCCESS : EXIT_FAILURE;
}
