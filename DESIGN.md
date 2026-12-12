# cppsnet design

This is the contract for implementing cppsnet: a C++23 implementation of the **unchanged C API of csnet** (csnet commit
`990cc9d`, the C library in `../csnet`, which is the reference for every behavior). Library and unit tests are C++, the tools
(`cmd/`) and the end-to-end tests (`tests/e2e/`) are the C programs of csnet, copied unchanged and linked against
`libscion.a`. On top of the C API, the library has a C++ API (section 11), which the examples (`examples/`, C++
programs) use.

The endhost API (`control_plane/endhost_api/`, `segment.cpp` and their tests), the `scmp_error` example and the TLS
test data (`tests/unit/testdata/tls`) follow a later csnet: commit `5687d50`. Its commit `2322b41` (drop the picotls
patch, which upstream merged) is not ported yet: `lib/quic` keeps its picotls pin and patch.

The headers in `lib/**/*.hpp` are the **interfaces between the modules**. They are complete: an implementer does not
change them (if something is really wrong, make the smallest additive change and say so in the report). Read the header
of your module and of everything it calls, then port the C file(s) of csnet.

Contents: 1 Rules, 2 Layout and module map, 3 Types and ownership, 4 Errors, 5 The C API (extern "C"), 6 Module notes,
7 Tests, 8 Platforms and ESP32, 9 Building and checking, 10 Done and report, 11 The C++ API.

## 1 Rules

- **C++23**, built with `-fno-exceptions -fno-rtti`. No exceptions: never `throw`/`try`, never call `.value()` or `.at()`
  (they abort), never `std::stoi` and friends (use `strtol`, `std::from_chars`). No RTTI: no `dynamic_cast`/`typeid`.
- **Lean code**, the binary sizes are compared with C, Rust and Zig: no `<iostream>`/`<sstream>`/`<regex>`/`<locale>`,
  no `std::format`/`std::print`, no `std::function` (use templates or a function pointer + `void *ctx`, which the C API
  uses anyway), no `std::shared_ptr`, no `std::filesystem`. Print and format with `printf`/`snprintf`/`fprintf`
  exactly like csnet (the text output of `scion_path_print`, `scion_scmp_error_str`, ... must stay identical). Allowed:
  `<vector> <string> <string_view> <unordered_map> <array> <span> <optional> <expected> <memory> <algorithm> <utility>
  <cstdint> <cstring> <cstdio> <cstdlib> <cmath> <ctime> <variant>` and POSIX/BSD socket headers.
- **RAII and value types** instead of manual `malloc`/`free` and linked lists. `std::vector` replaces `scion_list`,
  `std::unordered_map` replaces `scion_map` (there is no `list`/`map` module). No raw owning pointers except at the C
  API boundary (section 5).
- **Memory**: the standard containers abort the program if they cannot allocate (without exceptions): this is the
  documented deviation from csnet, which returned `SCION_ERR_MEM_ALLOC_FAIL` in many places. Objects handed to the C
  caller are allocated with `new (std::nothrow)` and the code returns `SCION_ERR_MEM_ALLOC_FAIL` if that yields
  `nullptr` (like csnet). Arrays that the C caller frees with `free()` (only `scion_path_collection_as_array()`, the
  data of an echo message) use `malloc`/`calloc`.
- **Warnings**: the library compiles without warnings with `-Wall -Wextra -Wconversion -Wsign-conversion` (Debug builds
  use `-Werror`). Use `static_cast` for narrowing. `assert` like csnet for the preconditions of the C API.
- Platform code (Linux, macOS, ESP32) is guarded like in csnet (section 8). `lib/util/jsmn.h` is the third-party
  tokenizer of csnet, compile it as C++ (silence its warnings with `#pragma GCC diagnostic` around the include if
  needed).
- Style: tabs, the clang-format style of the repository (`.clang-format`), Doxygen comments for the public headers only
  (they are unchanged), plain comments elsewhere. Every file has the Apache license header like the existing ones.

## 2 Layout and module map

```
include path root: lib/            internal headers:  #include "common/isd_as.hpp"
                   lib/include/    public headers:    #include <scion/scion.h>   (verbatim from csnet, never change)
```

Internal headers are `.hpp`, sources `.cpp`, in the directory structure of csnet's `lib/`. The one exception is
`lib/util/addr.h`: it is a **C header** (with `extern "C"` guards) because `cmd/ping.c` and `cmd/traceroute.c` include it.
Everything else is in `namespace scion` (`scion::rpc` for the gRPC helper). Tests are in `tests/unit/`.

### Who implements what

Four implementers work in parallel on disjoint files (**FOUND, NET, PATHS, SOCKET**). `lib/CMakeLists.txt` and
`esp32/main/CMakeLists.txt` already list all `.cpp` files; each file currently is a stub with a TODO line. Replace the
stubs of your module, do not edit the files of the others.

| csnet file | C++ file (header) | Owner | Public C functions implemented there | Calls (other modules) |
|---|---|---|---|---|
| `error.c` | `error.cpp` (`error.hpp`) | FOUND | `scion_strerror` + `scion::strerror` (same texts) | – |
| `common/isd_as.c` | `common/isd_as.cpp` (`common/isd_as.hpp`) | FOUND | `scion_ia_parse`, `scion_ia_str`, `scion_ia_print`; `scion::ia_parse`, `scion::ia_to_string` | – |
| `common/hop_field.c` | `common/hop_field.cpp` | FOUND | – | `util/endian.hpp` |
| `common/info_field.c` | `common/info_field.cpp` | FOUND | – | `util/endian.hpp` |
| `common/as_entry.c` | `common/as_entry.cpp` (`common/as_entry.hpp`) | FOUND | – (`byte_size(AsEntry)`) | – |
| `common/path_segment.c` | `common/path_segment.cpp` | FOUND | – (`byte_size(PathSegment)`) | – |
| `util/addr.c` | `util/addr.cpp` (`util/addr.h`) | FOUND | `scion_addr_parse`, `scion_addr_from_ip`, `scion_addr_print` | `common/isd_as.hpp` |
| `data_plane/path.c` | `data_plane/path.cpp` (`data_plane/path.hpp`) | FOUND | `scion_path_reverse`, `scion_path_get_numhops`, `scion_path_is_down`, `scion_path_set_router_alert`, `scion_path_free`, `scion_path_get_metadata`, `scion_path_print`, `scion_path_print_metadata` | `path_metadata.hpp` (`c_view`, `path_metadata_print`), hop/info field |
| `data_plane/packet.c` | `data_plane/packet.cpp` (`data_plane/packet.hpp`) | FOUND | – | `path.hpp` |
| `data_plane/checksum.c` | `data_plane/checksum.cpp` (`data_plane/checksum.hpp`) | – | – | `packet.hpp` |
| `control_plane/topology.c` | `control_plane/topology.cpp` (`control_plane/topology.hpp`) | NET | `scion_topology_get_local_ia`, `scion_topology_free` | – |
| `control_plane/control_service/topology_file.c` | `control_plane/control_service/topology_file.cpp` (`control_plane/topology.hpp`) | NET | `scion_topology_from_file` | `util/jsmn.h`, `util/addr.h` helpers |
| `control_plane/network.c` | `control_plane/network.cpp` (`control_plane/network.hpp`) | NET | `scion_network`, `scion_network_free`, `scion_network_get_local_addr_family` | – |
| `control_plane/segment.c` | `control_plane/segment.cpp` (`control_plane/segment.hpp`) | NET | – | protobuf-c, `control_plane.hpp` (`fetch_chain`) |
| `control_plane/control_plane.h` | `control_plane/control_plane.hpp` | – | – (`ControlPlane`, the API of a topology's `control_plane`, which `fetch_segments`, `fetch_chain`, `fetch_trc` call) | – |
| `control_plane/control_service/control_service.c` | `control_plane/control_service/control_service.cpp` (`control_service.hpp`) | NET | – | `http2_rpc.hpp`, protobuf-c, `segment.hpp` |
| `control_plane/control_service/http2_rpc.c` | `control_plane/control_service/http2_rpc.cpp` (`http2_rpc.hpp`) | NET | – | nghttp2, zlib |
| `control_plane/control_service/bootstrapper.c` | `control_plane/control_service/bootstrapper.cpp` (`bootstrapper.hpp`) | NET | `scion_bootstrap` | `resolv`, libcurl |
| `control_plane/endhost_api/connectrpc.c` | `control_plane/endhost_api/connectrpc.cpp` (`connectrpc.hpp`, namespace `scion::connectrpc`) | – | – | sockets, `getaddrinfo` |
| `control_plane/endhost_api/endhost_api.c` | `control_plane/endhost_api/endhost_api.cpp` (`kEndhostApi` of `control_plane.hpp`) | – | – | `connectrpc.hpp`, protobuf-c (`endhost/v1/*.proto`), `segment.hpp` |
| `control_plane/endhost_api/topology_api.c` | `control_plane/endhost_api/topology_api.cpp` (`control_plane/topology.hpp`) | – | `scion_topology_from_endhost_api` | `connectrpc.hpp` |
| `control_plane/graph.c` | `control_plane/graph.cpp` (`control_plane/graph.hpp`) | PATHS | – | `path_metadata.hpp`, `path.hpp` (`path_raw_init`), `topology.hpp` (`topology_next_underlay_hop`) |
| `control_plane/path_metadata.c` | `control_plane/path_metadata.cpp` (`control_plane/path_metadata.hpp`) | PATHS | – (`path_metadata_collect`, `path_metadata_print`, the member functions of `PathMetadata`) | `as_entry.hpp`, `scion_ia_print` |
| `control_plane/policy.c` | `control_plane/policy.cpp` | PATHS | `scion_policy_highest_mtu`, `scion_policy_least_hops`, `scion_policy_lowest_latency`, `scion_policy_highest_bandwidth`, `scion_policy_min_mtu` | `common/path_collection.hpp`, `util/sort.hpp` |
| `common/path_collection.c` | `common/path_collection.cpp` (`common/path_collection.hpp`) | PATHS | `scion_path_collection_free`, `_find`, `_pop`, `_first`, `_sort`, `_filter`, `_size`, `_as_array`, `_print` | `path.hpp`, `util/sort.hpp` |
| `control_plane/path_collection.c` | `control_plane/path_collection.cpp` (`control_plane/path_collection.hpp`) | PATHS | `scion_path_collection_fetch` | `segment.hpp`, `graph.hpp`, `topology.hpp`, `network.hpp` |
| `data_plane/udp.c` | `data_plane/udp.cpp` (`data_plane/udp.hpp`) | SOCKET | – | `util/endian.hpp` |
| `data_plane/scmp.c` | `data_plane/scmp.cpp` (`data_plane/scmp.hpp`) | SOCKET | `scion_scmp_error_str`, `scion_scmp_error_print`, `scion_scmp_echo_len`, `_echo_serialize`, `_echo_deserialize`, `scion_scmp_traceroute_serialize`, `_traceroute_deserialize` | `util/endian.hpp`, `scion_ia_str` |
| `data_plane/selector.c` | `data_plane/selector.cpp` (`data_plane/selector.hpp`) | SOCKET | – (`scion::default_selector()`) | `common/path_collection.hpp` |
| `data_plane/underlay.c` | `data_plane/underlay.cpp` (`data_plane/underlay.hpp`) | SOCKET | – | – |
| `data_plane/socket.c` | `data_plane/socket.cpp` (`data_plane/socket.hpp`) | SOCKET | `scion_socket`, `scion_bind`, `scion_connect`, `scion_send`, `scion_sendto`, `scion_sendmsg`, `scion_recv`, `scion_recvfrom`, `scion_recvmsg`, `scion_close`, `scion_getsockopt`, `scion_setsockopt`, `scion_getsockname`, `scion_getsockfd`, `scion_setsockpolicy`, `scion_setsockselector`, `scion_setsockerrhandler` | packet, udp, path, scmp, selector, timestamp, underlay, `path_collection_fetch`, `topology_next_underlay_hop`, `path_collection_mark_down`/`_carry_over` |
| `data_plane/timestamp.c` | `data_plane/timestamp.cpp` (`data_plane/timestamp.hpp`, `data_plane/timestamp_state.hpp`) | SOCKET | `scion_timestamp_set_level`, `scion_timestamp_get_rx`, `scion_timestamp_get_tx`, `scion_set_hwtimestamping` | socket |
| `data_plane/path_cache.c` | `data_plane/path_cache.cpp` (`data_plane/path_cache.hpp`) | – | – (`scion::PathCache`) | `common/path_collection.hpp` |
| `control_plane/pki/cert.c`, `cert_chain.c`, `trc.c` | `control_plane/pki/cert.cpp`, `cert_chain.cpp`, `trc.cpp` (namespace `scion::pki`) | – | – | mbedTLS (X.509, ASN.1, PSA) |
| `control_plane/network_trcs.c` | `control_plane/network_trcs.cpp` (`control_plane/network_trcs.hpp`) | – | `scion_network_load_trcs` | `pki/*`, `control_plane.hpp` (`fetch_trc`) |
| `quic/quic.c`, `tls_picotls.c`, `tls_quictls.c` | `quic/quic.cpp`, `tls_picotls.cpp`, `tls_quictls.cpp` (`quic/tls.hpp`, namespace `scion::quic`; separate library `scion_quic`) | – | `scion_quic_*` (`scion/scion_quic.h`) | the C API of the library, ngtcp2, picotls + mbedTLS or quictls |
| `util/list.c`, `util/map.c` | – (dropped) | – | – | – |
| `util/endian.h` | `util/endian.hpp` (header only, done) | – | – | – |
| (new) | `util/sort.hpp` (header only, done) | – | – | – |

Notes on the split: `common/path_collection.*` (the collection and its public C functions) belongs to PATHS, not to FOUND.
FOUND must finish its headers' functions first because everything depends on them; the other three do not wait: work
against the headers.

## 3 Types and ownership

All types are declared in the headers. Summary:

**Opaque handles** of the C API (the public headers only forward-declare `struct scion_X;`) are the C++ classes
themselves, defined at global scope under their C name, with an alias in `namespace scion`:

| C name | Defined in | Alias | Created by | Freed by |
|---|---|---|---|---|
| `struct scion_path` | `data_plane/path.hpp` | `scion::Path` | `new (std::nothrow)` in the control plane (`build_paths`, empty path in `path_collection_fetch`) and in `scion_recvfrom`/`scion_recvmsg` (path of a packet) | `scion_path_free` (`delete`), the owning collection |
| `struct scion_path_collection` | `common/path_collection.hpp` | `scion::PathCollection` | `path_collection_fetch` | `scion_path_collection_free` (`delete`) |
| `struct scion_topology` | `control_plane/topology.hpp` | `scion::Topology` | `scion_topology_from_file` | `scion_topology_free` |
| `struct scion_network` | `control_plane/network.hpp` | `scion::Network` | `scion_network` | `scion_network_free` |
| `struct scion_socket` | `data_plane/socket.hpp` | `scion::Socket` | `scion_socket` | `scion_close` |
| `struct scion_quic_conn` | `quic/quic.cpp` | – | `scion_quic_connect` | `scion_quic_close` |

(`scion_network` and `scion_socket` are also function names of the C API, so the alias is written
`struct ::scion_network`; use `struct scion_network *` in declarations.)

**Plain public C structs** are used as they are: `scion_policy`, `scion_selector`, `scion_scmp_error_handler`,
`scion_scmp_error`, `scion_scmp_echo`, `scion_scmp_traceroute`, `scion_path_interface`, `scion_geo_coordinates`,
`scion_timestamp`, `scion_path_predicate`, `scion_path_comparator`, `scion_path_metadata`.

**Internal value types** (namespace `scion`, all copyable/movable unless noted, they own everything):

| Type | Header | C counterpart |
|---|---|---|
| `HopField`, `InfoField` | `common/hop_field.hpp`, `common/info_field.hpp` | `scion_hop_field`, `scion_info_field` |
| `AsEntry`, `HopEntry`, `PeerEntry`, `StaticInfoExtension`, `LatencyInfo`, `BandwidthInfo`, `GeoCoordinates`, `PathSegmentExtensions` | `common/as_entry.hpp` | `scion_as_entry`, ... (the maps are `std::unordered_map<uint64_t, T>` keyed by interface ID; an absent extension is an empty map; `note` is `std::optional<std::string>`) |
| `PathSegment`, `SegmentInfo`, `SegmentType` | `common/path_segment.hpp` | `scion_path_segment`, ... |
| `PathSegmentList` | `control_plane/segment.hpp` | `scion_path_segment_list` |
| `SplitSegments` | `control_plane/control_service/control_service.hpp` | `scion_split_segments` |
| `PathMetadata` (class, copyable) | `control_plane/path_metadata.hpp` | `scion_path_metadata` (the public C struct is the `c_view()`) |
| `PathMetaHdr`, `PathRaw` (`std::vector<uint8_t>`), `PathType`, `PathFields` (fixed arrays, no allocation) | `data_plane/path.hpp` | `scion_path_meta_hdr`, `scion_path_raw`, `scion_path_type`, `scion_path_fields` |
| `Underlay` | `data_plane/underlay.hpp` | `scion_underlay` |
| `Packet`, `Udp` (plain values, non-owning views) | `data_plane/packet.hpp`, `data_plane/udp.hpp` | `scion_packet`, `scion_udp` |
| `PathCache` | `data_plane/path_cache.hpp` | `scion_path_cache` |
| `pki::Certs` (move only, owns an `mbedtls_x509_crt` list), `pki::CertChain`, `pki::Trc` | `control_plane/pki/*.hpp` | `mbedtls_x509_crt`, `scion_cert_chain`, `scion_trc` |
| `TrcStore` (`std::mutex` + `std::vector<pki::Trc>`) | `control_plane/network_trcs.hpp` | `scion_trc_store` |
| `BorderRouter` | `control_plane/topology.hpp` | `scion_border_router` |
| `TimestampState` | `data_plane/timestamp_state.hpp` | `scion_socket_timestamps` |

Ownership rules:

- `Path` owns its raw path (`PathRaw`, empty for `PathType::Empty`) and its metadata (`unique_ptr<PathMetadata>`,
  `nullptr` for empty paths, paths of received packets and reversed paths). `Path` is move only.
- `PathCollection` owns its paths as `unique_ptr<Path>`; pointers to a path stay valid when the collection is sorted or
  filtered. `socket->current_path` and the selector's `current` are non-owning pointers into the collection. A path
  that is removed from the collection (`scion_path_collection_pop`) is released to the caller (`release()`), who frees
  it with `scion_path_free`.
- Sending and receiving do not allocate (csnet's zero-allocation data plane): `Packet` and `Udp` own nothing,
  `packet_serialize` / `udp_serialize` write only the headers and `scion_sendmsg` sends header, path, UDP header and the
  buffers of the caller as the vectors of one `sendmsg`. `packet_deserialize` / `udp_deserialize` point into the
  buffer. `scion_recvmsg` receives the headers in a stack head buffer (1232 bytes, an SCMP error fits whole) and the
  rest of the packet directly in the buffers of the caller, then moves the data to their start; data that does not fit
  is truncated (`MSG_TRUNC`). The path of a received packet is copied into a path from `scion_path_create()`
  (`path_set_raw`), whose `PathRaw` has the capacity of the longest SCION path, so the vector is never grown again.
- `scion_sendto` to a destination the socket is not connected to uses the `PathCache` of the socket (8 destinations,
  least recently used evicted), which `scion_setsockpolicy` clears.
- SCMP errors and echos are deserialized without copying: `packet` / `data` point into the received buffer.
- A network owns its TRCs (`unique_ptr<TrcStore>`, `nullptr` without TRCs). The store is locked while it is read or
  updated; the TRCs are not locked while a TRC update is fetched.
- `scion_network` does not own the topology (the caller keeps it alive, as in csnet).
- `PathMetadata::c_view()` hands out `const scion_path_metadata *` pointing into the vectors; it is cached and valid
  until the metadata changes or dies. Policies and the metadata code work on the vectors, only
  `scion_path_get_metadata` uses `c_view()`.
- `byte_size` functions (`AsEntry`, `PathSegment`, `PathSegmentList`, `path_byte_size`) are diagnostics with the exact
  formulas of the header comments (they use `size()`, not `capacity()`), the tests check those formulas.

## 4 Errors

`using Error = int;` (0 = `kOk`, negative = a `SCION_ERR_*` value of `include/scion/scion.h`), and
`template <class T> using Result = std::expected<T, Error>;` (`error.hpp`).

- A function that produces a value returns `Result<T>`, a function that only succeeds or fails returns `Error`
  (`[[nodiscard]]`). The error values are **exactly the ones of the C functions** they replace (see the comments of the
  headers and the C sources); the `extern "C"` wrappers return them unchanged.
- Return a failure with `return scion::fail(SCION_ERR_X);`, check with `if (!r) return scion::fail(r.error());` (or
  `return r.error();` in a function that returns `Error`). Never `r.value()`.
- Functions that never fail in C (hop/info field serialization, UDP header, ...) are `void`/plain returns.
- C functions that return `ssize_t` (`scion_send*`, `scion_recv*`) return the byte count or the negative error, like csnet.
- Soft failures that csnet printed with `fprintf(stderr, ...)`/`printf` keep printing the same text.

## 5 The C API (extern "C")

- Each `.cpp` that implements public functions includes the public header **first** (so that the declarations and
  linkage are the ones of the header and a mismatch is a compile error) and defines the functions in one
  `extern "C" { ... }` block, or marks each definition `extern "C"`. The wrappers are thin: validate arguments like
  csnet (`assert` where csnet asserts), convert to the C++ types, call the C++ function, convert the result.
- Public global objects (`scion_policy_highest_mtu`, ...) are defined in `extern "C"` blocks after the include of the
  public header (which declares them `extern const`), so they have external linkage.
- Behavior that must stay exactly like csnet: all error codes, argument checks and their error values, what happens on
  `NULL` (`scion_path_free(NULL)`, `scion_path_collection_free(NULL)`, `scion_topology_free(NULL)`, ... are no-ops where
  csnet's are), printing formats, the order of sorted paths (`util/sort.hpp` replicates the tie handling of csnet's list
  merge sort, **use it for every sort**), socket semantics (flags, address families, SCMP error handling, path
  refresh and expiry, `MSG_*` handling) and the semantics of the csnet commits up to `990cc9d` (SCMP helpers internal,
  selector/policy by pointer, const-correct API).
- Passing a `scion_path_collection *` to a policy or selector callback (public C callbacks) works on the same object.
- `scion_path_collection_as_array` returns a `calloc`ed array of `scion_path *` of the collection (not copies), freed
  with `free()` by the caller.

## 6 Module notes

**FOUND**: `error`: copy the texts of `lib/error.c`; `scion::strerror(int)` and `scion_strerror(int)` agree.
`isd_as`: parsing/formatting are those of `lib/common/isd_as.c` (ISD 1-65535 decimal, AS in hex groups `ff00:0:110`
or decimal below 2^32; `SCION_ERR_INVALID_ISD_AS_STR`; `scion_ia_str` fails with `SCION_ERR_BUF_TOO_SMALL`).
`path.cpp`: serialization/deserialization (`path_serialize`, `path_deserialize`, `path_raw_reverse`, meta header),
`scion_path_set_router_alert` (the interface counting of csnet, see its comments), `path_is_same`,
`path_is_affected_by_scmp_error`, `path_print_interfaces`, `scion_path_print*`. `scion_path_reverse` swaps src/dst,
reverses the raw path and drops the metadata. `scion_path_get_numhops` uses `metadata->interfaces.size() / 2 + 1`
(0 for an empty path). `packet.cpp`: the SCION common header and address header (see csnet `packet.c`).

**NET**: `topology`: `topology_from_json` is `parse_topology` of csnet (jsmn); keep all validations and the
error codes (`tests/unit/control_plane/testdata/*.json` are the test inputs); `local_addr_family` from the addresses.
`segment`: `path_segments_from_protobuf` verifies the AS entries of every segment if the network has TRCs
(`verify_segment`, the signature input of csnet, chains cached per conversion, TRC updates fetched as the key IDs refer
to them), leaves out the segments that do not verify and converts the protobuf segments to a `PathSegmentList` (casts,
the latency microseconds split, static info maps). The requests of a network to the control plane go through
`control_plane/control_plane.hpp` (`fetch_segments`, `fetch_chain`, `fetch_trc`), which the control service implements
in `control_plane/control_service/` (as in csnet): `split_segments` is the case table of the header comment,
`path_segments_lookup` builds the `SegmentsRequest` with protobuf-c, calls `scion::rpc::request` (the authority is the
address of the server); error mapping as documented in the header (`grpc_status_to_error`). The generated protobuf-c
C code is in `${CMAKE_CURRENT_BINARY_DIR}/generated` (`#include "proto/control_plane/v1/seg.pb-c.h"` etc.), it is C and
is compiled by the C compiler. `http2_rpc`: nghttp2 session with the callbacks of csnet, the gzip-decompression of the
response (zlib `inflateInit2(&stream, 15 + 32)`, auto-detects gzip/deflate), the PING, the error mapping of the header. Wrap C headers in
`extern "C"` if they lack guards. `bootstrapper`: port of `bootstrapper.c` (resolv `res_nquery`, libcurl, `FILE` output of
the topology); not compiled for the ESP32.

**PATHS**: `graph.cpp` is the biggest file: port the algorithm (dmg, edges, shortcuts, peering, solution sorting
`scion_path_sol_less`, `scion_path_solution_to_path`, duplicate/loop filtering) with `std::vector`/`std::unordered_map`
instead of the hand-made linked structures; the **order and number of the paths must be identical to csnet** (the graph
tests check them). `path_metadata.cpp`: collection of latency/bandwidth/geo/link types/internal hops/notes (port with
`std::unordered_map` keyed by the interface pair), `path_metadata_print` identical output, and the out-of-line
members of `PathMetadata` (copy constructor, copy assignment, `c_view()` which builds the cached `View`: `meta`
points to the vectors, `geo` converts `GeoCoordinates` to `scion_geo_coordinates` with the address as `char *` into
the strings, `notes` as `char *` array). `policy.cpp`: the four policies and `scion_policy_min_mtu` with the sort
comparators of csnet. `path_collection.cpp` (common): the C functions + `mark_down` and `carry_over` (monotonic time
in ns + 1). Both `path_collection.cpp` files: see the headers.

**SOCKET**: `scmp.cpp`: the SCMP message formats, strings and the C functions; the error struct of the C API keeps
`packet` as `const uint8_t *` pointing into the received buffer (`scmp_error_deserialize`).
`socket.cpp`: port of the 1355 lines of `socket.c`; `scion_socket` fields as in `socket.hpp`; socket creation
(`new (std::nothrow) Socket`), `scion_close` closes the fd and deletes it. The SCMP error handler is called for received
SCMP errors after `path_collection_mark_down`. `timestamp.cpp`: Linux implementation with the kernel timestamps behind
`#if defined(__linux__)`, the other platforms like csnet. `udp.cpp`, `underlay.cpp`, `selector.cpp`: see headers.

## 7 Tests

Unit tests are C++ with **doctest**, built without exceptions (`DOCTEST_CONFIG_NO_EXCEPTIONS_BUT_WITH_ALL_ASSERTS`), one
executable `unit_tests`, registered in CTest with `doctest_discover_tests`, one CTest test per doctest test case, with the label `unit`. They mirror `../csnet/tests/unit/`
file by file: port **every test case of the C test, same inputs and same assertions**, as `TEST_CASE("<module>: <name>")`
(`<name>` is the cmocka function name without `test_`); a cmocka fixture becomes a small struct/helper. Add tests for the
C++-only helpers (`ia_parse`, `merge_sort`, `byte_size`, `PathMetadata::c_view`, ...).

| csnet test | C++ test (owner) | Notes |
|---|---|---|
| `common/test_hop_field.c`, `test_info_field.c`, `test_isd_as.c` | `common/test_hop_field.cpp`, `test_info_field.cpp`, `test_isd_as.cpp` (FOUND) | |
| `data_plane/test_path.c`, `test_packet.c` | `data_plane/test_path.cpp`, `test_packet.cpp` (FOUND) | `test_packet` uses `scion::udp_*` of SOCKET |
| `util/test_addr.c` | `util/test_addr.cpp` (FOUND) | the C functions of `util/addr.h` |
| `util/test_list.c`, `util/test_map.c` | dropped | replaced by std containers |
| `control_plane/test_topology.c`, `test_segment.c` | `control_plane/test_topology.cpp`, `test_segment.cpp` (NET) | the segment tests fork a fake control service like the C test; `TEST_TOPOLOGY_DATA_DIR` |
| `control_plane/test_graph.c`, `test_path_metadata.c`, `test_policy.c` | `control_plane/test_graph.cpp`, `test_path_metadata.cpp`, `test_policy.cpp` (PATHS) | |
| `data_plane/test_udp.c`, `test_scmp.c`, `test_selector.c`, `test_underlay.c`, `test_socket.c`, `test_timestamp.c`, `socket_fixture.c/.h` | `data_plane/test_udp.cpp`, `test_scmp.cpp`, `test_selector.cpp`, `test_underlay.cpp`, `test_socket.cpp`, `test_timestamp.cpp`, `socket_fixture.cpp/.hpp` (SOCKET) | the Linux-only tests stay `#ifdef __linux__` |
| `data_plane/test_path_cache.c` | `data_plane/test_path_cache.cpp` | |
| `data_plane/test_checksum.c` | `data_plane/test_checksum.cpp` | |
| `control_plane/test_trc.c`, `test_cert_chain.c`, `test_network_trcs.c` | `control_plane/test_trc.cpp`, `test_cert_chain.cpp`, `test_network_trcs.cpp` | fixtures in `testdata/pki`, `testdata/trcs*`; `TEST_PKI_DATA_DIR` |
| `quic/test_quic.c`, `quic_test_server.c`, `quic_test_tls_*.c` | `quic/test_quic.cpp`, `quic_test_server.cpp/.hpp`, `quic_test_tls_*.cpp` | only with `-DBUILD_QUIC=ON`; the server is a C++ port (`std::thread`, no doctest assertions in the server thread) |

- A test file includes `"testing.hpp"` (doctest, `parse_ia`, `test_topology_path`). The include root for tests is `lib/`
  and `tests/unit/`.
- The tests test the C++ API of the headers where csnet's tests called the internal C functions, and the public C API
  (`<scion/...>`) where csnet's tests called that (sockets, collections, policies). Both are available in the same
  executable.
- Topologies and networks for tests are built by filling `scion::Topology` / `scion::Network` by value (a topology
  whose network fetches from the control plane sets `control_plane`, e.g. `&scion::kControlService`).
- Never skip or weaken a test: if csnet's test cannot be ported literally say why in the report.
- **While the modules are being implemented in parallel the library does not link completely.** Check your own work
  with the object files (`cmake --build build --target scion` compiles all sources), and link a private test
  executable that contains only the sources you need if a dependency is still a stub (put it under the scratchpad,
  not in the tree). The integration step links everything and runs `ctest -L unit`.

## 8 Platforms and ESP32

- Supported: Linux, macOS, ESP-IDF v6.1 (esp32c6, esp32s3, same sources). Guards like csnet: `#if defined(__linux__)`
  for the kernel timestamps/error queue, `#if defined(__APPLE__)` for the macOS differences, `MSG_CONFIRM`/`MSG_MORE`
  default to 0 and `MSG_ERRQUEUE` is Linux only (`IMPLEMENTED_RECV_FLAGS` accordingly), `ESP_PLATFORM` for the ESP-IDF.
- ESP32 build: `esp32/` is an ESP-IDF project with csnet's example ported to C++ (`main/main.cpp`, on the C++ API of
  section 11; with `CONFIG_CSNET_QUIC` it runs `examples/simple_quic_client.cpp`) and, like csnet, two components:
  `esp32/components/scion` compiles the library sources (without `bootstrapper.cpp`) and the C++ API (`lib/api/`) with
  `-std=gnu++23 -fno-exceptions -fno-rtti`, `esp32/components/scion_quic` the QUIC client with ngtcp2 and picotls and
  its C++ API (`CONFIG_CSNET_QUIC`). mbedTLS is the one of ESP-IDF.
  nghttp2/zlib come from the managed components (`idf_component.yml`), protobuf-c from the ESP-IDF, the protobuf C code
  is generated with the host `protoc` (`-DSCION_PREBUILT_DEPENDENCIES=<dir>` skips building it).
  The sources must therefore only use what the ESP-IDF's newlib/lwIP/libstdc++ provide: no `<filesystem>`, no
  `std::thread` in the library (`std::mutex` is fine, it is backed by pthreads), plain sockets and `poll`, `fopen` for
  the topology file.
- Wire formats are big endian, use `util/endian.hpp`; never cast a buffer pointer to a multi-byte type.

## 9 Building and checking

```bash
# configure (the dependencies of csnet that are already built, with mbedTLS, Google Benchmark and the sources of
# ngtcp2 and picotls, are in .deps, 72 MB, not versioned)
cmake -S . -B build -DBUILD_LIB=ON -DBUILD_CMD=ON -DBUILD_TESTS=ON -DBUILD_EXAMPLES=OFF -DBUILD_QUIC=ON \
      -DSCION_PREBUILT_DEPENDENCIES=$PWD/.deps
cmake --build build --target scion unit_tests     # library and tests
ctest --test-dir build -L unit --output-on-failure
g++ -std=c++23 -fno-exceptions -fno-rtti -Wall -Wextra -Wconversion -fsyntax-only -Ilib -Ilib/include lib/<file>.cpp
```

(A build directory belongs under the scratchpad or `build*/`, which is ignored by git; never build inside `../csnet`.)
Without `SCION_PREBUILT_DEPENDENCIES` the dependencies are fetched and built: that works but takes much longer.
The mbedTLS of prebuilt dependencies must be built with `-DMBEDTLS_THREADING_C -DMBEDTLS_THREADING_PTHREAD`, as
`lib/CMakeLists.txt` does, or PSA is not thread-safe (`network_trcs: load_and_verify_concurrently` fails).

## 10 Done and report

A module is done when: all its `.cpp` files compile without warnings, every C function of the table above is defined
with the signature of the public header, the tests of the module are ported and pass (or are ready and wait for a
dependency, say so), and the behavior was compared with the C source. Report: files written, tests ported (counts),
deviations from csnet, changes you had to make to a header (and why), open problems.

## 11 The C++ API

The public C++ API is `lib/include/scion/scion.hpp` and `lib/include/scion/quic.hpp`, in namespace `scion::api` (the
namespace `scion` holds the internals, whose aliases `scion::Socket`, `scion::Path`, ... would clash). It is
implemented in `lib/api/` (`core.cpp`: errors, `Ia`, `SocketAddress`, `Topology`, `Network`; `path.cpp`: paths and
policies; `socket.cpp`: `Socket`, SCMP errors, timestamps) and `lib/quic/quic_api.cpp` (`quic::Connection`).
`lib/api/access.hpp` gives the implementation access to the library types behind the classes.

- The C++ API is built on the internal functions, not on the C API: the `extern "C"` functions and the C++ API call the
  same functions of namespace `scion` (`socket_open`, `socket_sendmsg`, `socket_recvmsg`, `path_reverse`,
  `path_collection_filter`, `policy_least_hops`, `timestamp_get_rx`, `quic::conn_connect`, ...).
- The classes own the library objects with `std::unique_ptr` and a deleter (move only). A `Network` owns its
  `Topology`; sockets and QUIC connections borrow the network, which must outlive them. `PathView` is a non-owning
  reference to a path, `PathCollection` owns its paths unless it is the collection of a socket that a policy or a
  selector gets.
- Errors are `scion::api::Error`, an `enum class` with the values of the `SCION_ERR_*` codes, results are
  `std::expected<T, Error>`.
- Exceptions to the rules of section 1, for the C++ API only: policies, selectors and SCMP error handlers are
  `std::function`s (the socket keeps them on the heap and registers a C callback that calls them), durations are
  `std::chrono` types. No `std::filesystem`, `<iostream>` or `std::format`.
- `lib/api/*.cpp` are not part of the unity build of the Release library, so programs of the C API do not link the C++
  API. The ESP32 components compile it (`api::bootstrap()` fails with `Error::BootstrappingFail` there, the ESP32 has
  no bootstrapper).
- Tests: `tests/unit/api/` and `tests/unit/quic/test_quic_api.cpp`.
