# The benchmarks use Google Benchmark, which is written in C++. bench_socket.cc is the one of csnet, unchanged: it uses
# only the C API, so the implementations of the API can be compared with the same benchmarks.

if (NOT CMAKE_BUILD_TYPE STREQUAL "Release")
    message(WARNING "The benchmarks measure the build type ${CMAKE_BUILD_TYPE}, use Release for meaningful results")
endif ()

if (SCION_PREBUILT_DEPENDENCIES AND EXISTS ${SCION_PREBUILT_DEPENDENCIES}/lib/libbenchmark.a)
    # Google Benchmark was built before, with the other dependencies
    set(BENCHMARK_DIR ${SCION_PREBUILT_DEPENDENCIES})
else ()
    set(BENCHMARK_DIR ${CMAKE_CURRENT_BINARY_DIR}/dependencies)

    # Fetch Google Benchmark (https://github.com/google/benchmark), a library for microbenchmarks.
    ExternalProject_Add(
            google_benchmark
            GIT_REPOSITORY https://github.com/google/benchmark.git
            GIT_TAG v1.9.1
            GIT_SHALLOW TRUE
            UPDATE_DISCONNECTED TRUE
            CMAKE_ARGS -DCMAKE_INSTALL_PREFIX=${BENCHMARK_DIR} -DCMAKE_INSTALL_LIBDIR=lib -DCMAKE_BUILD_TYPE=Release -DBENCHMARK_ENABLE_TESTING=OFF -DBENCHMARK_INSTALL_DOCS=OFF ${DEPENDENCY_LAUNCHER_ARGS}
            BUILD_BYPRODUCTS ${BENCHMARK_DIR}/lib/libbenchmark.a ${BENCHMARK_DIR}/lib/libbenchmark_main.a
    )
endif ()

add_executable(benchmarks
        bench_socket.cc
)
if (TARGET google_benchmark)
    add_dependencies(benchmarks google_benchmark)
endif ()

target_compile_definitions(benchmarks PRIVATE BENCH_TOPOLOGY="${CMAKE_CURRENT_SOURCE_DIR}/topology.json")

# Give the benchmarks access to the internal headers and to the headers of Google Benchmark
target_include_directories(benchmarks PRIVATE ${PROJECT_SOURCE_DIR}/lib ${BENCHMARK_DIR}/include)

find_package(Threads REQUIRED)
target_link_libraries(benchmarks PRIVATE scion ${BENCHMARK_DIR}/lib/libbenchmark_main.a
        ${BENCHMARK_DIR}/lib/libbenchmark.a Threads::Threads)

add_test(NAME benchmarks COMMAND benchmarks)
set_tests_properties(benchmarks PROPERTIES LABELS "benchmark")
