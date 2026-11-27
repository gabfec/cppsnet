## Examples

This directory contains examples for using the cppsnet library on UNIX-like systems. The examples are C++23 programs
that use the C++ API of the library: `scion/scion.hpp` (namespace `scion::api`) and, for the QUIC client,
`scion/quic.hpp`. As mentioned in the [main README](../README.md#requirements), running the examples **requires a
running SCION network**. Some examples have additional requirements documented below.

The following examples are available:

- `udp.cpp`: Shows how to send and receive a UDP packet. Requires a running `scripts/run-testserver.sh`.

- `paths.cpp`: Shows how to fetch the available paths to a specific destination in the network. Run it with a
  directory of TRCs, e.g. `network/scion-testnet/topos/default/certs`, to verify the paths.

- `choose_path.cpp`: Shows how to send a packet over a specific path in the network. Requires a running
  `scripts/run-testserver.sh`.

- `server.cpp`: Shows how to implement a simple server that receives incoming packets and answers them over the path
  they came with. Run `scripts/run-testclient.sh` to receive a packet.

- `simple_quic_client.cpp`: Shows how to use the QUIC library (`scion/quic.hpp`, see [docs/quic.md](../docs/quic.md)):
  sends a message on a QUIC stream and prints the answer. Requires `-DBUILD_QUIC=ON` and a running
  `scripts/run-quic-server.sh`.

- `scmp_error.cpp`: Shows how to catch and decode SCMP errors when sending packets. Requires a running
  `scmp_error_generator.cpp`.

- `scmp_error_generator.cpp`: Answers each packet it receives on 127.0.0.100:31002 with an SCMP error, for
  `scmp_error.cpp`. Both run in the local AS.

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

`simple_quic_client.c` and `simple_quic_client.h` are the C version of the QUIC client (C API, `scion/scion_quic.h`).
They are not built here: the ESP32 example (`esp32/main`, a C program) compiles them and calls `simple_quic_client()`,
see [esp32/README.md](../esp32/README.md). They stay until the ESP32 example is ported to C++.
