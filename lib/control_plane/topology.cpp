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

#include "scion/scion_topology.h"

#include "control_plane/topology.hpp"

#include <cassert>
#include <cstddef>

namespace scion {

Result<Underlay> topology_next_underlay_hop(const Topology &topology, scion_ifid ifid)
{
	for (const BorderRouter &br : topology.border_routers) {
		bool match = ifid == kInterfaceAny;
		for (size_t i = 0; !match && i < br.ifids.size(); i++) {
			match = br.ifids[i] == ifid;
		}
		if (match) {
			Underlay underlay;
			underlay.addr = br.addr;
			underlay.addrlen = br.addr_len;
			underlay.addr_family = static_cast<scion_addr_family>(br.addr.ss_family);
			return underlay;
		}
	}

	return fail(SCION_ERR_TOPOLOGY_INVALID);
}

} // namespace scion

extern "C" {

scion_ia scion_topology_get_local_ia(const struct scion_topology *topo)
{
	assert(topo != nullptr);

	return topo->ia;
}

void scion_topology_free(struct scion_topology *topo)
{
	delete topo;
}

} // extern "C"
