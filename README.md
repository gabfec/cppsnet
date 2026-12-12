# cppsnet

cppsnet is a C++ implementation of the [csnet](https://github.com/scionproto-contrib/csnet) library for communicating
over a SCION network. More information about SCION can be found
[here](https://docs.scion.org/en/latest/overview.html). cppsnet has a **C++23 API** (`scion/scion.hpp`, namespace
`scion::api`, and `scion/quic.hpp` for QUIC) and exposes the **unchanged C API** of csnet, a
[BSD-socket-like](https://en.wikipedia.org/wiki/Berkeley_sockets) API to send and receive SCION packets: the C headers
in `lib/include/scion/` are the ones of csnet. The library, its unit tests and the examples (`examples/`, and the
ESP32 example in `esp32/`) are written in C++23, the examples use the C++ API. The command line tools (`cmd/`) are the
C programs of csnet, unchanged.

cppsnet is one of several implementations of the same API that are compared with each other (C: csnet, Rust: rsnet, Zig:
zsnet, C++: cppsnet), for example by the size of the binaries on Linux and on the ESP32.

### Feature Summary:

- Linux, MacOS and ESP32 support
- UDP over SCION
- QUIC over SCION (optional library, also on the ESP32), see [docs/quic.md](./docs/quic.md)
- Verification of the path segments against the TRCs of the ISDs (control-plane PKI)
- SCMP (ICMP for SCION)
- Explicit SCION path selection
- Path selection policies
- Automatic DNS-based end-host bootstrapping (not on the ESP32)
- SCION ping and traceroute tools

To get started follow the building and installation instructions below and afterward continue with
the [Getting Started Guide](./docs/getting-started.md).

## Requirements

Building and installing the library and examples requires CMake 3.22 or newer
(download [here](https://cmake.org/download/)) and a C++23 compiler (GCC 13 or newer, or a recent Clang).

All the other requirements are fetched automatically with CMake and installed in the workspace build directory, ensuring
the rest of the system remains unaffected: nghttp2, zlib, protobuf and protobuf-c, curl, mbedTLS 4.1 (the
certificates and signatures of the control plane), for the QUIC library ngtcp2 and picotls (or quictls), for the unit
tests [doctest](https://github.com/doctest/doctest) and for the benchmarks
[Google Benchmark](https://github.com/google/benchmark). Building protobuf takes a while. To skip it, point the option
`SCION_PREBUILT_DEPENDENCIES` to a directory with the dependencies that were built before (it must contain `bin/protoc`,
`bin/protoc-gen-c`, `lib/libnghttp2.a`, `lib/libz.a`, `lib/libprotobuf-c.a`, `lib/libcurl.a`, `lib/libmbedtls.a`,
`lib/libmbedx509.a`, `lib/libtfpsacrypto.a` and the `include/` directories of them, for example the
`lib/dependencies` directory of a csnet build). It may also contain `lib/libbenchmark.a` and `lib/libbenchmark_main.a`
with `include/benchmark`, and the sources of ngtcp2 and picotls (with the patch of `lib/quic/patches` applied) in
`src/ngtcp2` and `src/picotls`, which are then not fetched either.

Running the examples (in `./examples`) additionally requires a running local SCION Network (see
[Local SCION Network Setup](#local-scion-network-setup)), some examples have additional requirements, see the
[README](./examples/README.md).

## Building and Installation

Set up the CMake build directory in `./build-release` with

```bash
cmake -DCMAKE_BUILD_TYPE=Release -DBUILD_LIB=ON -DBUILD_CMD=ON -DBUILD_EXAMPLES=ON -DBUILD_TESTS=OFF -DBUILD_DOCS=OFF -B build-release
```

The following options exist:

- `BUILD_LIB`: build the library in `./lib`
- `BUILD_CMD`: build the command line tools in `./cmd`
- `BUILD_EXAMPLES`: build the examples in `./examples`.
- `BUILD_QUIC`: build the QUIC library in `./lib/quic` (`SCION_QUIC_TLS=picotls|quictls`), see
  [docs/quic.md](./docs/quic.md). Needed by the QUIC client example.
- `BUILD_TESTS`: build the unit tests in `./tests/unit` and the end-to-end tests in `./tests/e2e`.
- `BUILD_DOCS`: build the docs which are output to `./docs/api`.
- `BUILD_BENCHMARKS`: build the benchmarks in `./benchmarks`, see [Running the Benchmarks](#running-the-benchmarks).
- `SCION_PREBUILT_DEPENDENCIES`: use dependencies that were built before, see above.

Build everything with

```bash
cmake --build build-release
```

To install the library execute:

```bash
 cmake --install build-release --prefix "your installation directory"
```

The installation produces the static libraries `lib/libscion.a`, `lib/libnghttp2.a`, `lib/libz.a`,
`lib/libprotobuf-c.a`, `lib/libcurl.a`, `lib/libmbedtls.a`, `lib/libmbedx509.a`, `lib/libtfpsacrypto.a`, the public
header files in `include/scion/` and the command-line tools
`bin/ping` and `bin/traceroute`. When using the library link against all of these libraries and the C++ standard
library: a C program is linked with `c++` (or `-lstdc++`), a CMake project that links the `scion` target gets this
automatically.

### The API of the Control Plane

The function that creates the topology of the local AS chooses the API of the control plane that the library uses:

- `scion_topology_from_file()` (`scion::api::Topology::from_file()`) uses the control service of the AS, with a
  topology file of the AS that `scion_bootstrap()` can fetch.
- `scion_topology_from_endhost_api()` (`scion::api::Topology::from_endhost_api()`) uses the
  [SCION endhost API](https://docs.scion.org/en/latest/dev/design/endhost-api.html), which tells the library the
  routers of the AS, with its URL, `https://<host>[:<port>][/<prefix>]` or `http://<host>[:<port>][/<prefix>]`. Over
  https, the library verifies the certificate of the endhost API with the CA certificates of the system
  (`SSL_CERT_FILE`, or the CA bundle of the system; the certificate bundle of ESP-IDF on the ESP32), or with those of a
  PEM file with `scion_topology_from_endhost_api_with_ca()` (`Topology::from_endhost_api(url, ia, ca_file)`). Plain
  http does not authenticate the endhost API, which must then be reached over a trusted network, such as the loopback
  interface of the host.

As in csnet, only these functions refer to the code of their API: with a library of separate object files (a Debug
build, the ESP32 components), an application with only the topology file contains neither the endhost API nor the TLS
of mbedTLS. The Release build of `libscion.a` is one translation unit (see `lib/CMakeLists.txt`), so a statically
linked application contains both APIs, and the TLS of mbedTLS (`libmbedtls.a`, which the library links now).

### The C++ API

C++ programs include `scion/scion.hpp` (and `scion/quic.hpp` for the QUIC client of `scion_quic`). The classes of the
namespace `scion::api` own what they create (RAII, move only), and the functions that can fail return a
`std::expected<T, scion::api::Error>` instead of throwing:

```cpp
auto topology = scion::api::Topology::from_file("topology.json");
auto network = scion::api::Network::create(std::move(*topology));
auto socket = scion::api::Socket::open(*network, scion::api::AddressFamily::Ipv4);
if (auto connected = socket->connect(*scion::api::SocketAddress::parse("10.0.0.1", 31000),
        *scion::api::Ia::parse("1-ff00:0:110")); !connected) {
    std::printf("%s\n", scion::api::error_message(connected.error()));
}
auto sent = socket->send(scion::api::as_bytes("Hello, SCION!"));
```

Path policies (`scion::api::Policy`) and path selectors (`scion::api::Selector`) are callables, the library's own
policies are in `scion::api::policy`. The examples in `./examples` show the rest of the API.

## Local SCION Network Setup

See the [csnet README](https://github.com/scionproto-contrib/csnet#local-scion-network-setup): the scripts in `scripts/`
are the same. Set up a local SCION Network with `scripts/setup-network.sh` and start it with
`sudo scripts/run-testnet.sh`.

## ESP32

ESP32 specific instructions can be found [here](./esp32/README.md).

## Library Development

The design of the C++ code (module map, types, error handling, conventions) is described in [DESIGN.md](./DESIGN.md).

### Differences to csnet

- The library is C++23 without exceptions and RTTI. The linked-list and hash-map utilities of csnet are replaced by
  `std::vector` and `std::unordered_map`, so there is no `list` and `map` module and no tests for them.
- If the system is out of memory, the standard containers abort the program, whereas csnet returned
  `SCION_ERR_MEM_ALLOC_FAIL` in many places. Allocations of the objects that the C API hands out still return the error.
- The QUIC library (`lib/quic`) is C++ too: `quic.cpp` and the TLS backends `tls_picotls.cpp` / `tls_quictls.cpp`
  wrap ngtcp2, picotls, mbedTLS and quictls, which stay C libraries, as csnet does. Its tests use a C++ port of the
  test server of csnet.
- The API of the control plane of a topology (`control_plane/control_plane.hpp`) is a struct of function pointers as
  in csnet, but without `free_topology`: the topology owns the server of the endhost API as a value. The ConnectRPC
  client of the endhost API (`control_plane/endhost_api/connectrpc.cpp`) returns the message of a response as a
  `std::vector`.
- The C API, its error codes and its behavior are unchanged. In addition, the library has a C++ API (`scion/scion.hpp`,
  `scion/quic.hpp`), which csnet does not have, and the examples (also the one for the ESP32) are C++ programs that
  use it.

### Building in Debug Mode

```bash
cmake -DCMAKE_BUILD_TYPE=Debug -DBUILD_LIB=ON -DBUILD_CMD=ON -DBUILD_EXAMPLES=ON -DBUILD_TESTS=ON -DBUILD_DOCS=ON -B build-debug
cmake --build build-debug
```

Debug builds use `-Werror` and the address, undefined behavior and leak sanitizers.

### Running the Tests Locally

The unit tests are C++ tests with doctest (`tests/unit/`, one `test_<module>.cpp` per module of `lib/`, the tests of the
C++ API in `tests/unit/api/` and `tests/unit/quic/test_quic_api.cpp`), registered in
CTest with the label `unit`:

```bash
ctest --output-on-failure -L unit --test-dir build-debug
```

The end-to-end tests (`tests/e2e`, label `e2e`) are C programs, unchanged. They need the local SCION network, which they
start and stop themselves, and no other local SCION network must be running:

```bash
sudo ctest --extra-verbose --output-on-failure -L e2e --test-dir build-debug
```

### Running the Benchmarks

The benchmarks (`benchmarks/bench_socket.cc`, the one of csnet, unchanged) use
[Google Benchmark](https://github.com/google/benchmark). They use only the C API, so they measure cppsnet exactly as
they measure csnet. Build them in Release mode, as the sanitizers of the Debug build change the results:

```bash
cmake -DCMAKE_BUILD_TYPE=Release -DBUILD_BENCHMARKS=ON -B build-bench
cmake --build build-bench --target benchmarks
ctest --extra-verbose -L benchmark --test-dir build-bench
```

The benchmarks can also be run directly with `build-bench/benchmarks/benchmarks`, which takes the options of Google
Benchmark, for example `--benchmark_filter=<regex>` or `--benchmark_format=json`. `scion_send_recv` sends a packet
over loopback and receives it with SCION sockets, `udp_send_recv` does the same with plain UDP sockets, so the
difference is the time the library spends on a packet.

### Code Quality

To automatically format the code install `clang-format` and run

```
find . -iname "*.h" -o -iname "*.hpp" -o -iname "*.c" -o -iname "*.cpp" | xargs clang-format -i
```
