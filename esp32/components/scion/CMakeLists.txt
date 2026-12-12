# Copyright 2026 ETH Zurich
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#   http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# The cppsnet library (lib/) as an ESP-IDF component, with its C API and its C++ API (lib/api, scion/scion.hpp). Other
# projects can use it (and scion_quic) by adding this directory's parent to EXTRA_COMPONENT_DIRS. The library is C++23
# and, as everywhere, built without exceptions and RTTI (the defaults of ESP-IDF, CONFIG_COMPILER_CXX_EXCEPTIONS and
# CONFIG_COMPILER_CXX_RTTI). The bootstrapper is not part of the ESP32 build, as in csnet: there is no DNS resolver and
# no libcurl (scion::api::bootstrap() fails with Error::BootstrappingFail).
set(CPPSNET_DIR ${CMAKE_CURRENT_LIST_DIR}/../../..)
get_filename_component(CPPSNET_DIR ${CPPSNET_DIR} ABSOLUTE)
set(LIB ${CPPSNET_DIR}/lib)

set(SOURCES
        ${LIB}/control_plane/control_service/control_service.cpp
        ${LIB}/control_plane/control_service/http2_rpc.cpp
        ${LIB}/control_plane/control_service/topology_file.cpp
        ${LIB}/control_plane/endhost_api/connectrpc.cpp
        ${LIB}/control_plane/endhost_api/endhost_api.cpp
        ${LIB}/control_plane/endhost_api/topology_api.cpp
        ${LIB}/control_plane/segment.cpp
        ${LIB}/control_plane/pki/cert.cpp
        ${LIB}/control_plane/pki/cert_chain.cpp
        ${LIB}/control_plane/pki/trc.cpp
        ${LIB}/control_plane/graph.cpp
        ${LIB}/control_plane/network.cpp
        ${LIB}/control_plane/network_trcs.cpp
        ${LIB}/control_plane/policy.cpp
        ${LIB}/control_plane/path_collection.cpp
        ${LIB}/control_plane/path_metadata.cpp
        ${LIB}/control_plane/topology.cpp
        ${LIB}/common/isd_as.cpp
        ${LIB}/common/path_segment.cpp
        ${LIB}/common/as_entry.cpp
        ${LIB}/common/hop_field.cpp
        ${LIB}/common/info_field.cpp
        ${LIB}/common/path_collection.cpp
        ${LIB}/data_plane/checksum.cpp
        ${LIB}/data_plane/scmp.cpp
        ${LIB}/data_plane/path.cpp
        ${LIB}/data_plane/path_cache.cpp
        ${LIB}/data_plane/packet.cpp
        ${LIB}/data_plane/underlay.cpp
        ${LIB}/data_plane/selector.cpp
        ${LIB}/data_plane/socket.cpp
        ${LIB}/data_plane/timestamp.cpp
        ${LIB}/data_plane/udp.cpp
        ${LIB}/error.cpp
        ${LIB}/util/addr.cpp
        # The C++ API
        ${LIB}/api/core.cpp
        ${LIB}/api/path.cpp
        ${LIB}/api/socket.cpp
)

idf_component_register(SRCS ${SOURCES}
        INCLUDE_DIRS ${LIB}/include
        PRIV_INCLUDE_DIRS ${LIB}
        REQUIRES protobuf-c lwip mbedtls pthread)

# The early expansion of the build system, which only collects the requirements, cannot run the commands below
if (NOT CMAKE_BUILD_EARLY_EXPANSION)
    # C++23 (std::expected, std::span) without exceptions and RTTI
    target_compile_options(${COMPONENT_LIB} PRIVATE
            $<$<COMPILE_LANGUAGE:CXX>:-std=gnu++23>
            $<$<COMPILE_LANGUAGE:CXX>:-fno-exceptions>
            $<$<COMPILE_LANGUAGE:CXX>:-fno-rtti>)

    # Generate the C code of the .proto files with protoc and protoc-gen-c, built with the compilers of the host (or
    # taken from -DSCION_PREBUILT_DEPENDENCIES=<directory with bin/protoc and bin/protoc-gen-c>). This has to follow
    # idf_component_register(), as the early expansion of the build system cannot run it.
    include(${CPPSNET_DIR}/cmake/GenerateProto.cmake)

    if (SCION_PREBUILT_DEPENDENCIES)
        set(PROTO_TOOLS_DIR ${SCION_PREBUILT_DEPENDENCIES})
        set(PROTO_DEPENDS)
    else ()
        include(${CPPSNET_DIR}/cmake/ProtobufTools.cmake)
        set(PROTO_TOOLS_DIR ${CMAKE_CURRENT_BINARY_DIR}/protobuf-tools)
        scion_add_protobuf_tools(INSTALL_DIR ${PROTO_TOOLS_DIR} HOST_COMPILERS)
        set(PROTO_DEPENDS DEPENDS protobuf protobuf-c)
    endif ()

    set(GENERATED_DIR ${CMAKE_CURRENT_BINARY_DIR}/generated)
    scion_generate_proto(scion_proto
            PROTOC ${PROTO_TOOLS_DIR}/bin/protoc
            PLUGIN ${PROTO_TOOLS_DIR}/bin/protoc-gen-c
            ROOT ${CPPSNET_DIR}/proto
            OUTPUT_DIR ${GENERATED_DIR}
            PROTOS
            google/protobuf/timestamp.proto
            proto/crypto/v1/signed.proto
            proto/control_plane/v1/cppki.proto
            proto/control_plane/experimental/v1/seg_detached_extensions.proto
            proto/control_plane/v1/seg_extensions.proto
            proto/control_plane/v1/seg.proto
            proto/endhost/v1/path.proto
            proto/endhost/v1/trust.proto
            proto/endhost/v1/underlay.proto
            ${PROTO_DEPENDS}
    )

    target_sources(${COMPONENT_LIB} PRIVATE ${scion_proto_SOURCES})
    target_include_directories(${COMPONENT_LIB} PRIVATE ${GENERATED_DIR})
    add_dependencies(${COMPONENT_LIB} scion_proto)
endif ()
