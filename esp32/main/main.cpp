// Copyright 2024 ETH Zurich
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//   http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// The ESP32 example: connects to the Wi-Fi (or Ethernet), mounts the SPIFFS partition with the topology and runs the
// UDP example, or with CONFIG_CSNET_QUIC the QUIC client example (examples/simple_quic_client.cpp). The LED shows the
// state: blue while it runs, green if the example succeeded, red if it failed. Everything SCION goes through the C++
// API of the library (scion/scion.hpp, scion/quic.hpp).

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <optional>
#include <span>
#include <string>
#include <utility>

#include <netinet/in.h>
#include <sys/socket.h>

#include "esp_idf_version.h"
#include "esp_netif.h"
#include "esp_spiffs.h"
#include "esp_system.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "led_strip.h"
#include "nvs_flash.h"

#if ESP_IDF_VERSION <= ESP_IDF_VERSION_VAL(5, 1, 0)
#include "lwip/apps/sntp.h"
#else
#include "esp_netif_sntp.h"
#endif

#include "protocol_examples_common.h"

#include <scion/scion.hpp>

#ifdef CONFIG_CSNET_QUIC
#include <scion/quic.hpp>

#include "simple_quic_client.hpp"
#endif

// HEAP DEBUGGING
// #include "esp_heap_trace.h"
// #define NUM_RECORDS 2000
// static heap_trace_record_t trace_record[NUM_RECORDS];

// The example creates its topology with the endhost API if the csnet example menu enables it, or else from the topology
// file. Both calls are compiled, and the compiler drops the other one.
#ifdef CONFIG_CSNET_ENDHOST_API
#define USE_ENDHOST_API true
#define ENDHOST_API_URL CONFIG_CSNET_ENDHOST_API_URL
#else
#define USE_ENDHOST_API false
#define ENDHOST_API_URL ""
#endif

namespace
{

using namespace std::chrono_literals;

using scion::api::AddressFamily;
using scion::api::FetchOptions;
using scion::api::Ia;
using scion::api::Network;
using scion::api::PathView;
using scion::api::Socket;
using scion::api::SocketAddress;
using scion::api::Topology;

constexpr int kBlinkGpio = 48;
constexpr const char *kTopologyPath = "/spiffs/topology.json";

led_strip_handle_t led_strip;

// Taken from BLINK example
// https://github.com/espressif/esp-idf/blob/dbce23f8a449eb436b0b574726fe6ce9a6df67cc/examples/get-started/blink/main/blink_example_main.c#L44
void configure_led()
{
	/* LED strip initialization with the GPIO and pixels number*/
	led_strip_config_t strip_config{};
	strip_config.strip_gpio_num = kBlinkGpio;
	strip_config.max_leds = 1; // at least one LED on board
	led_strip_rmt_config_t rmt_config{};
	rmt_config.resolution_hz = 10 * 1000 * 1000; // 10MHz
	rmt_config.flags.with_dma = false;
	ESP_ERROR_CHECK(led_strip_new_rmt_device(&strip_config, &rmt_config, &led_strip));
	/* Set all LED off to clear all pixels */
	led_strip_clear(led_strip);
}

void set_led(std::uint32_t red, std::uint32_t green, std::uint32_t blue)
{
	led_strip_set_pixel(led_strip, 0, red, green, blue);
	led_strip_refresh(led_strip);
}

void set_led_failed()
{
	set_led(1, 0, 0);
}

// The IPv4 address of the Wi-Fi interface (port 0), the local address of the sockets
SocketAddress wifi_address()
{
	esp_netif_t *netif = get_example_netif_from_desc(EXAMPLE_NETIF_DESC_STA);
	ESP_ERROR_CHECK(netif == nullptr ? ESP_FAIL : ESP_OK);
	esp_netif_ip_info_t ip_info;
	ESP_ERROR_CHECK(esp_netif_get_ip_info(netif, &ip_info));

	sockaddr_in addr{};
	addr.sin_family = AF_INET;
	addr.sin_port = htons(0);
	addr.sin_addr.s_addr = ip_info.ip.addr;
	auto address = SocketAddress::from_native(reinterpret_cast<const sockaddr *>(&addr), sizeof(addr));
	ESP_ERROR_CHECK(address ? ESP_OK : ESP_FAIL);
	return *address;
}

#ifdef CONFIG_CSNET_QUIC
// QUIC client example (examples/simple_quic_client.cpp) against scripts/run-quic-server.sh.
void quic_example_task(void *)
{
	// The client runs in a block of its own: what it allocated is freed before the task deletes itself
	{
		scion::api::quic::Config config;
		config.local_address = wifi_address();
#ifdef CONFIG_CSNET_QUIC_DEBUG
		config.debug = true;
#endif
		const bool ok = simple_quic_client(kTopologyPath, std::move(config));
		std::printf("QUIC example %s, minimum free heap: %u bytes\n", ok ? "succeeded" : "failed",
			static_cast<unsigned>(esp_get_minimum_free_heap_size()));
		set_led(ok ? 0 : 1, ok ? 1 : 0, 0);
	}
	vTaskDelete(nullptr);
}
#endif

// Sends two packets to the test server (scripts/run-testserver.sh) and receives the answers: the first over the path
// the socket chooses, the second over a path with 8 hops and an MTU of 1400.
void udp_example()
{
	const SocketAddress src_addr = wifi_address();

	auto topology = USE_ENDHOST_API ? Topology::from_endhost_api(ENDHOST_API_URL) : Topology::from_file(kTopologyPath);
	if (!topology) {
		std::printf("ERROR: Topology init failed with error code: %d\n", std::to_underlying(topology.error()));
		return;
	}

	auto network = Network::create(std::move(*topology));
	if (!network) {
		std::printf("ERROR: Network init failed with error code: %d\n", std::to_underlying(network.error()));
		return;
	}

	auto dst_addr = SocketAddress::parse("fd00:f00d:cafe::7f00:55", 31000);
	if (!dst_addr) {
		std::printf("ERROR: Invalid destination address: %d\n", std::to_underlying(dst_addr.error()));
		return;
	}
	const Ia dst_ia(0x2ff0000000222);

	auto socket = Socket::open(*network, AddressFamily::Ipv4);
	if (!socket) {
		std::printf("ERROR: Socket setup failed with error code: %d\n", std::to_underlying(socket.error()));
		set_led_failed();
		return;
	}

	socket->set_debug(true);

	if (auto ret = socket->set_receive_timeout(1s); !ret) {
		std::printf("ERROR: Setting SO_RCVTIMEO failed: %d\n", std::to_underlying(ret.error()));
		return;
	}

	if (auto ret = socket->bind(src_addr); !ret) {
		std::printf("ERROR: Socket bind failed with error code: %d\n", std::to_underlying(ret.error()));
		return;
	}

	if (auto ret = socket->connect(*dst_addr, dst_ia); !ret) {
		std::printf("ERROR: Socket connect failed with error code: %d\n", std::to_underlying(ret.error()));
		return;
	}

	if (auto ret = socket->local_address(); !ret) {
		std::printf("ERROR: Socket getname failed with error code: %d\n", std::to_underlying(ret.error()));
		return;
	}

	std::printf("\n\n");

	// ### Showpaths ###
	auto paths = network->fetch_paths(dst_ia, FetchOptions{ .debug = true });
	if (!paths) {
		std::printf("ERROR: Failed to fetch paths with error code: %d\n", std::to_underlying(paths.error()));
		return;
	}

	std::printf("\nPath lookup from %s to %s\n", network->local_ia().to_string().c_str(), dst_ia.to_string().c_str());
	paths->print();

	// ### Send and Receive ###
	constexpr const char *kTx = "Hello, SCION!";
	auto sent = socket->send(scion::api::as_bytes(kTx));
	if (!sent) {
		std::printf("ERROR: Send failed with error code: %d\n", std::to_underlying(sent.error()));
		set_led_failed();
		return;
	}
	std::printf("[Sent %zu bytes]: \"%s\"\n", *sent, kTx);

	vTaskDelay(200 / portTICK_PERIOD_MS);

	std::array<std::byte, 200> rx_buf{};
	auto received = socket->receive(std::span(rx_buf).first(rx_buf.size() - 1));
	if (!received) {
		std::printf("ERROR: Receive failed with error code: %d\n", std::to_underlying(received.error()));
		set_led_failed();
		return;
	}

	// ### Set Path (and resent UDP) ###
	const std::optional<PathView> path = paths->find(
		[](PathView candidate) { return candidate.hop_count() == 8 && candidate.mtu() == 1400; });
	if (!path) {
		std::printf("ERROR: Failed to find path meeting criteria\n");
		return;
	}

	// Send and receive
	constexpr const char *kTx2 = "Hello, Scion! (using sendto with a specific path)";
	std::printf("\nUsing Path:\n");
	path->print();
	sent = socket->send_to(scion::api::as_bytes(kTx2), *dst_addr, dst_ia, *path);
	if (!sent) {
		std::printf("ERROR: Send failed with error code: %d\n", std::to_underlying(sent.error()));
		set_led_failed();
		return;
	}
	std::printf("[Sent %zu bytes]: \"%s\"\n", *sent, kTx2);

	vTaskDelay(200 / portTICK_PERIOD_MS);

	received = socket->receive(std::span(rx_buf).first(rx_buf.size() - 1));
	if (!received) {
		std::printf("ERROR: Receive failed with error code: %d\n", std::to_underlying(received.error()));
		set_led_failed();
		return;
	}

	std::printf("Done.\n");

	set_led(0, 1, 0);
}

void example_task(void *)
{
	// The paths, the socket and the network are freed when udp_example() returns, before the task deletes itself
	udp_example();
	vTaskDelete(nullptr);
}

} // namespace

extern "C" void app_main(void)
{
	ESP_ERROR_CHECK(nvs_flash_init());
	ESP_ERROR_CHECK(esp_netif_init());
	ESP_ERROR_CHECK(esp_event_loop_create_default());

	configure_led();
	set_led(0, 0, 1);

	/* This helper function configures Wi-Fi or Ethernet, as selected in menuconfig.
	 * See "Establishing Wi-Fi or Ethernet Connection" section in
	 * examples/protocols/README.md for more information about this function.
	 */
	ESP_ERROR_CHECK(example_connect());

	// mount SPIFFS partition
	esp_vfs_spiffs_conf_t spiffs_conf{};
	spiffs_conf.base_path = "/spiffs";
	spiffs_conf.partition_label = nullptr;
	spiffs_conf.max_files = 1;
	spiffs_conf.format_if_mount_failed = false;

	ESP_ERROR_CHECK(esp_vfs_spiffs_register(&spiffs_conf));

#ifdef CONFIG_CSNET_QUIC
#if ESP_IDF_VERSION > ESP_IDF_VERSION_VAL(5, 1, 0)
	// The validity of certificates and SCION paths depends on the time
	esp_sntp_config_t sntp_config = ESP_NETIF_SNTP_DEFAULT_CONFIG("pool.ntp.org");
	esp_netif_sntp_init(&sntp_config);
	if (esp_netif_sntp_sync_wait(pdMS_TO_TICKS(15000)) != ESP_OK) {
		std::printf("WARNING: time not synchronized\n");
	}
#endif
	(void)xTaskCreate(&quic_example_task, "quic_example_task",
		/* stackDepth: */ 1024 * 32,
		/* parameters: */ nullptr,
		/* priority: */ 5,
		/* createdTask: */ nullptr);
	return;
#endif

	(void)xTaskCreate(&example_task, "example_task",
		/* stackDepth: */ 1024 * 32,
		/* parameters: */ nullptr,
		/* priority: */ 5,
		/* createdTask: */ nullptr);
}
