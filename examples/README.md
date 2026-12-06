## Examples

This directory contains examples for using the cppsnet library on UNIX-like systems. The examples are C++23 programs
that use the C++ API of the library: `scion/scion.hpp` (namespace `scion::api`) and, for the QUIC client,
`scion/quic.hpp`. As mentioned in the [main README](../README.md#requirements), running the examples **requires a
running SCION network**. Some examples have additional requirements documented below.

The following examples are available:

- `udp.cpp`: Shows how to send and receive a UDP packet. Requires a running `scripts/run-testserver.sh`.

- `paths.cpp`: Shows how to fetch the available paths to a specific destination in the network. Run it with a
  directory of TRCs, e.g. `network/scion-testnet/topos/default/certs`, to verify the paths.

- `endhost_api.cpp`: Shows how to use the
  [SCION endhost API](https://docs.scion.org/en/latest/dev/design/endhost-api.html) of the local AS instead of a
  topology file (`Topology::from_endhost_api()`): fetches the paths to an AS, e.g.
  `endhost_api_example https://endhost.example.org 2-ff00:0:222`, or
  `endhost_api_example --ca ca.pem https://192.0.2.1:8443 2-ff00:0:222` with the CA of a private PKI. Requires an AS
  that offers the endhost API.

- `choose_path.cpp`: Shows how to send a packet over a specific path in the network. Requires a running
  `scripts/run-testserver.sh`.

- `server.cpp`: Shows how to implement a simple server that receives incoming packets and answers them over the path
  they came with. Run `scripts/run-testclient.sh` to receive a packet.

- `simple_quic_client.cpp`: Shows how to use the QUIC library (`scion/quic.hpp`, see [docs/quic.md](../docs/quic.md)):
  sends a message on a QUIC stream and prints the answer. Requires `-DBUILD_QUIC=ON` and a running
  `scripts/run-quic-server.sh`.

- `scmp_error.cpp`: Shows how to catch and decode SCMP errors when sending packets. Run `scmp_error_example --server` in
  one terminal, which answers every packet with an SCMP error, and then `scmp_error_example` in another.

- `policy.cpp`: Shows how to use a custom path policy. Requires a running `scripts/run-testserver.sh`.

- `selector.cpp`: Shows how to implement a custom path selector that sends each packet over the next path and skips
  the paths that SCMP errors reported as down. Requires a running `scripts/run-testserver.sh`.

- `bootstrapper.cpp`: Shows how to use the bootstrapper. Requires you to be in a network where DNS-bootstrapping is
  configured, e.g. in the ETHZ network (via VPN for example).

- `messages.cpp`: Shows how to send a message gathered from several buffers and receive one into several buffers.
  Requires a running `scripts/run-testserver.sh`.

- `timestamps.cpp`: Shows how to get the timestamps of a sent and a received packet. It sends a packet to itself in
  the local AS. Run it with the name of a network interface to try hardware timestamps.

- `features.cpp`: Showcases some additional features of the library. Requires a running `scripts/run-testserver.sh`.

The QUIC client itself is the function `simple_quic_client()` (`simple_quic_client.cpp` and `.hpp`), the program is
`simple_quic_client_main.cpp`. The ESP32 example (`esp32/main`) compiles `simple_quic_client.cpp` and calls the
function, see [esp32/README.md](../esp32/README.md).
