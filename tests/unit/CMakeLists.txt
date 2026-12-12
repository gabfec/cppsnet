# Fetch doctest (https://github.com/doctest/doctest), a single header C++ unit testing framework.
set(DOCTEST_WITH_TESTS OFF CACHE BOOL "" FORCE)
set(DOCTEST_WITH_MAIN_IN_STATIC_LIB OFF CACHE BOOL "" FORCE)
set(DOCTEST_NO_INSTALL ON CACHE BOOL "" FORCE)
FetchContent_Declare(
        doctest
        GIT_REPOSITORY https://github.com/doctest/doctest.git
        GIT_TAG v2.5.3
        GIT_SHALLOW TRUE
)
FetchContent_MakeAvailable(doctest)
list(APPEND CMAKE_MODULE_PATH ${doctest_SOURCE_DIR}/scripts/cmake)
include(doctest)

# Declare test executable. The test files mirror lib/: one test_<module>.cpp per module.
add_executable(unit_tests
        main.cpp
        common/test_as_entry.cpp
        common/test_hop_field.cpp
        common/test_info_field.cpp
        common/test_isd_as.cpp
        common/test_path_collection.cpp
        control_plane/control_service/mock_control_service.cpp
        control_plane/control_service/test_control_service.cpp
        control_plane/control_service/test_topology_file.cpp
        control_plane/endhost_api/mock_server.cpp
        control_plane/endhost_api/test_connectrpc.cpp
        control_plane/endhost_api/test_endhost_api.cpp
        control_plane/endhost_api/test_topology_api.cpp
        control_plane/test_cert_chain.cpp
        control_plane/test_graph.cpp
        control_plane/test_network_trcs.cpp
        control_plane/test_path_metadata.cpp
        control_plane/test_policy.cpp
        control_plane/test_segment.cpp
        control_plane/test_trc.cpp
        data_plane/test_checksum.cpp
        data_plane/test_packet.cpp
        data_plane/test_path.cpp
        data_plane/test_path_cache.cpp
        data_plane/socket_fixture.cpp
        data_plane/test_scmp.cpp
        data_plane/test_selector.cpp
        data_plane/test_socket.cpp
        data_plane/test_timestamp.cpp
        data_plane/test_udp.cpp
        data_plane/test_underlay.cpp
        util/test_addr.cpp
        api/test_core.cpp
        api/test_path.cpp
        api/test_socket.cpp
)

target_compile_definitions(unit_tests PRIVATE
        TEST_TOPOLOGY_DATA_DIR="${CMAKE_CURRENT_SOURCE_DIR}/control_plane/testdata"
        TEST_PKI_DATA_DIR="${CMAKE_CURRENT_SOURCE_DIR}/control_plane/testdata/pki"
        TEST_TLS_DATA_DIR="${CMAKE_CURRENT_SOURCE_DIR}/testdata/tls"
        # The library and the tests are built without exceptions.
        DOCTEST_CONFIG_NO_EXCEPTIONS_BUT_WITH_ALL_ASSERTS
)
target_compile_options(unit_tests PRIVATE -fno-exceptions -fno-rtti)

# Link the SCION library and doctest to the tests
target_link_libraries(unit_tests PRIVATE scion doctest::doctest)

# Give tests access to the internal headers of the library (lib/), and to the headers of the dependencies (mbedTLS)
target_include_directories(unit_tests PRIVATE ${PROJECT_SOURCE_DIR}/lib ${CMAKE_CURRENT_SOURCE_DIR}
        ${SCION_DEPENDENCY_DIR}/include)
# The segment tests build protobuf messages and compress them: they need the headers of protobuf-c, zlib and the
# generated protobuf code, which are the private include directories of the library
target_include_directories(unit_tests PRIVATE $<TARGET_PROPERTY:scion,INCLUDE_DIRECTORIES>)

# Register every doctest test case as its own CTest test (found by running the binary with --list-test-cases)
doctest_discover_tests(unit_tests PROPERTIES LABELS "unit")

# The tests of the QUIC library (-DBUILD_QUIC=ON), compiled separately as they need the headers of ngtcp2 and of the
# TLS library, and run by the same executable
if (BUILD_QUIC)
    find_package(Threads REQUIRED)
    add_library(quic_tests OBJECT
            quic/test_quic.cpp
            quic/test_quic_api.cpp
            quic/quic_test_server.cpp
            quic/quic_test_tls_${SCION_QUIC_TLS}.cpp
            ${SCION_QUIC_TEST_SOURCES}
    )
    target_compile_definitions(quic_tests PRIVATE QUIC_TEST_DATA_DIR="${CMAKE_CURRENT_SOURCE_DIR}/testdata/tls"
            TEST_TOPOLOGY_DATA_DIR="${CMAKE_CURRENT_SOURCE_DIR}/control_plane/testdata"
            DOCTEST_CONFIG_NO_EXCEPTIONS_BUT_WITH_ALL_ASSERTS)
    target_compile_options(quic_tests PRIVATE $<$<COMPILE_LANGUAGE:CXX>:-fno-exceptions -fno-rtti>)
    target_include_directories(quic_tests PRIVATE ${PROJECT_SOURCE_DIR}/lib ${CMAKE_CURRENT_SOURCE_DIR})
    target_link_libraries(quic_tests PRIVATE scion_quic scion_quic_internal doctest::doctest)
    set_source_files_properties(${SCION_QUIC_TEST_SOURCES} PROPERTIES COMPILE_OPTIONS -w)

    target_link_libraries(unit_tests PRIVATE quic_tests scion_quic Threads::Threads)
endif ()
