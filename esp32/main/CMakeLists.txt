set(INCLUDES
        "."
)

set(SOURCES
        "main.cpp"
)

# QUIC client example, see components/scion_quic
if (CONFIG_CSNET_QUIC)
    list(APPEND SOURCES "../../examples/simple_quic_client.cpp")
    list(APPEND INCLUDES "../../examples")
endif ()

idf_component_register(SRCS ${SOURCES}
        INCLUDE_DIRS ${INCLUDES})

# C++23 like the library (the C++ API uses std::expected); exceptions and RTTI are off, the defaults of ESP-IDF
target_compile_options(${COMPONENT_LIB} PRIVATE $<$<COMPILE_LANGUAGE:CXX>:-std=gnu++23>)

spiffs_create_partition_image(storage ../spiffs_partition FLASH_IN_PROJECT)
