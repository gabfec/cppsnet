# Running the Example on ESP32

The example in `main/main.cpp` is the one of csnet ported to C++: it uses the C++ API of the library
(`scion/scion.hpp`, namespace `scion::api`) and calls the C API of the ESP-IDF for the LED, NVS, the network, SNTP and
SPIFFS. It runs the UDP example, or with `CONFIG_CSNET_QUIC` the QUIC client of `examples/simple_quic_client.cpp`
(`scion/quic.hpp`), which it compiles too. As in csnet, the project has two components: `components/scion` compiles
the sources of `lib/` with the C++ compiler of the ESP-IDF (GCC 15, C++23, without exceptions and RTTI, the defaults of
the ESP-IDF), the C API and the C++ API (`lib/api`), `components/scion_quic` the QUIC library (`lib/quic` with its C++
API, only with `CONFIG_CSNET_QUIC`). The library has no bootstrapper on the ESP32 (there is neither a DNS resolver nor libcurl),
as in csnet. HTTP/2 and zlib are the managed components `espressif/nghttp` and `espressif/zlib`, protobuf-c and mbedTLS
(certificates and signatures of the control plane, the cryptography of QUIC) are components of the ESP-IDF.

Other ESP-IDF projects use the library through the components, with
`set(EXTRA_COMPONENT_DIRS <cppsnet>/esp32/components)` in their `CMakeLists.txt` before `project()`.

The network setup, the topology, the firewall and the Wi-Fi are the same as for csnet, see
the [csnet ESP32 README](https://github.com/scionproto-contrib/csnet/blob/main/esp32/README.md) (copy your
`topology.json` to `esp32/spiffs_partition/topology.json`).

## The API of the Control Plane

The example uses the control service with the topology file of the SPIFFS partition. To use the endhost API instead,
enable it in `idf.py menuconfig` under csnet example and set its URL (`CONFIG_CSNET_ENDHOST_API`,
`CONFIG_CSNET_ENDHOST_API_URL`). The firmware then contains only the endhost API (the linker drops the unused functions
and the API that no topology refers to). An https URL verifies the endhost API with the certificate bundle of ESP-IDF
(`CONFIG_MBEDTLS_CERTIFICATE_BUNDLE`). The QUIC example reads the topology file.

## Requirements

- The [ESP-IDF toolchain](https://docs.espressif.com/projects/esp-idf/en/stable/esp32/get-started/linux-macos-setup.html)
  (tested with v6.1).
- The build generates the protobuf code with `protoc` of the host. Building protobuf for the host takes a while, with
  `-DSCION_PREBUILT_DEPENDENCIES=<directory with bin/protoc and bin/protoc-gen-c>` the tools of a build of the library
  for the host are used. If that directory also holds the sources of ngtcp2 and picotls (`src/ngtcp2`, `src/picotls`,
  see the main README), the QUIC component does not download them.

## Building

```bash
idf.py set-target esp32s3   # or esp32c6, ...
idf.py -DSCION_PREBUILT_DEPENDENCIES=<directory> build
```
