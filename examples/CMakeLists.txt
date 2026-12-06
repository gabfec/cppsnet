# The examples are C++ programs that use the C++ API of the library (scion/scion.hpp, and scion/quic.hpp for the QUIC
# client).

add_executable(bootstrapper_example bootstrapper.cpp)
target_link_libraries(bootstrapper_example PRIVATE scion)

add_executable(paths_example paths.cpp)
target_link_libraries(paths_example PRIVATE scion)

add_executable(endhost_api_example endhost_api.cpp)
target_link_libraries(endhost_api_example PRIVATE scion)

add_executable(choose_path_example choose_path.cpp)
target_link_libraries(choose_path_example PRIVATE scion)

add_executable(udp_example udp.cpp)
target_link_libraries(udp_example PRIVATE scion)

add_executable(features_example features.cpp)
target_link_libraries(features_example PRIVATE scion)

add_executable(policy_example policy.cpp)
target_link_libraries(policy_example PRIVATE scion)

add_executable(selector_example selector.cpp)
target_link_libraries(selector_example PRIVATE scion)

add_executable(server_example server.cpp)
target_link_libraries(server_example PRIVATE scion)

add_executable(scmp_error_example scmp_error.cpp)
target_link_libraries(scmp_error_example PRIVATE scion)

add_executable(scmp_error_generator_example scmp_error_generator.cpp)
target_link_libraries(scmp_error_generator_example PRIVATE scion)

add_executable(messages_example messages.cpp)
target_link_libraries(messages_example PRIVATE scion)

add_executable(timestamps_example timestamps.cpp)
target_link_libraries(timestamps_example PRIVATE scion)

# The QUIC client example needs the scion_quic library (-DBUILD_QUIC=ON)
if (BUILD_QUIC)
    # simple_quic_client.cpp is the client, which the ESP32 example (esp32/main) compiles too
    add_executable(simple_quic_client simple_quic_client_main.cpp simple_quic_client.cpp)
    target_link_libraries(simple_quic_client PRIVATE scion_quic)
endif ()
