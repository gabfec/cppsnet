// Copyright 2026 ETH Zurich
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

#include "quic_test_server.hpp"

#include <arpa/inet.h>
#include <array>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <functional>
#include <poll.h>

#include "testing.hpp"

namespace {

constexpr std::size_t kMaxUdpPayload = 1200;

std::uint64_t now_ns()
{
	timespec tp;
	clock_gettime(CLOCK_MONOTONIC, &tp);
	return static_cast<std::uint64_t>(tp.tv_sec) * NGTCP2_SECONDS + static_cast<std::uint64_t>(tp.tv_nsec);
}

ngtcp2_path make_path(QuicTestServer &s)
{
	ngtcp2_path path{};
	path.local.addr = reinterpret_cast<sockaddr *>(&s.local);
	path.local.addrlen = s.local_len;
	path.remote.addr = reinterpret_cast<sockaddr *>(&s.remote);
	path.remote.addrlen = s.remote_len;
	return path;
}

void send_packet(QuicTestServer &s, const std::uint8_t *data, std::size_t len)
{
	(void)scion_sendto(
		s.socket, data, len, 0, reinterpret_cast<const sockaddr *>(&s.remote), s.remote_len, s.remote_ia, nullptr);
}

void queue(QuicTestServer &s, const void *data, std::size_t len)
{
	const auto *bytes = static_cast<const std::uint8_t *>(data);
	s.tx.insert(s.tx.end(), bytes, bytes + len);
}

void write_packets(QuicTestServer &s)
{
	std::array<std::uint8_t, kMaxUdpPayload> buf;
	ngtcp2_path_storage ps;
	ngtcp2_pkt_info pi;
	bool blocked = false;

	ngtcp2_path_storage_zero(&ps);
	while (!s.closed) {
		ngtcp2_vec datav{ s.tx.data() + s.tx_off, s.tx.size() - s.tx_off };
		std::int64_t stream_id = -1;
		std::uint32_t flags = NGTCP2_WRITE_STREAM_FLAG_NONE;
		ngtcp2_ssize wdatalen = -1;

		if (!blocked && s.stream_id >= 0 && (datav.len > 0 || (s.tx_fin && !s.fin_sent))) {
			stream_id = s.stream_id;
			if (s.tx_fin) {
				flags |= NGTCP2_WRITE_STREAM_FLAG_FIN;
			}
		}
		const ngtcp2_ssize n = ngtcp2_conn_writev_stream(s.conn, &ps.path, &pi, buf.data(), buf.size(), &wdatalen,
			flags, stream_id, &datav, stream_id >= 0 ? 1 : 0, now_ns());
		if (n == NGTCP2_ERR_STREAM_DATA_BLOCKED) {
			blocked = true;
			continue;
		}
		if (n < 0) {
			s.closed = true;
			return;
		}
		if (wdatalen >= 0) {
			s.tx_off += static_cast<std::size_t>(wdatalen);
			if ((flags & NGTCP2_WRITE_STREAM_FLAG_FIN) != 0 && s.tx_off == s.tx.size()) {
				s.fin_sent = true;
			}
		}
		if (n == 0) {
			return;
		}
		send_packet(s, buf.data(), static_cast<std::size_t>(n));
	}
}

void close_connection(QuicTestServer &s)
{
	std::array<std::uint8_t, kMaxUdpPayload> buf;
	ngtcp2_path_storage ps;
	ngtcp2_pkt_info pi;
	ngtcp2_ccerr ccerr;

	ngtcp2_ccerr_set_application_error(&ccerr, kQuicTestCloseError, nullptr, 0);
	ngtcp2_path_storage_zero(&ps);
	const ngtcp2_ssize n
		= ngtcp2_conn_write_connection_close(s.conn, &ps.path, &pi, buf.data(), buf.size(), &ccerr, now_ns());
	if (n > 0) {
		send_packet(s, buf.data(), static_cast<std::size_t>(n));
	}
	s.closed = true;
}

void rand_cb(std::uint8_t *dest, std::size_t destlen, const ngtcp2_rand_ctx *rand_ctx)
{
	(void)rand_ctx;
	quic_test_tls_random(dest, destlen);
}

int get_new_connection_id_cb(
	ngtcp2_conn *conn, ngtcp2_cid *cid, std::uint8_t *token, std::size_t cidlen, void *user_data)
{
	(void)conn;
	(void)user_data;
	quic_test_tls_random(cid->data, cidlen);
	quic_test_tls_random(token, NGTCP2_STATELESS_RESET_TOKENLEN);
	cid->datalen = cidlen;
	return 0;
}

int handshake_completed_cb(ngtcp2_conn *conn, void *user_data)
{
	(void)conn;
	static_cast<QuicTestServer *>(user_data)->handshake_done = true;
	return 0;
}

int stream_open_cb(ngtcp2_conn *conn, std::int64_t stream_id, void *user_data)
{
	(void)conn;
	auto &s = *static_cast<QuicTestServer *>(user_data);
	if (s.stream_id < 0) {
		s.stream_id = stream_id;
	}
	return 0;
}

int recv_stream_data_cb(ngtcp2_conn *conn, std::uint32_t flags, std::int64_t stream_id, std::uint64_t offset,
	const std::uint8_t *data, std::size_t datalen, void *user_data, void *stream_user_data)
{
	auto &s = *static_cast<QuicTestServer *>(user_data);
	(void)offset;
	(void)stream_user_data;

	s.received.insert(s.received.end(), data, data + datalen);
	(void)ngtcp2_conn_extend_max_stream_offset(conn, stream_id, datalen);
	ngtcp2_conn_extend_max_offset(conn, datalen);

	if ((flags & NGTCP2_STREAM_DATA_FLAG_FIN) != 0 && !s.received_fin) {
		s.received_fin = true;
		if (s.mode == QuicTestMode::Echo) {
			queue(s, "echo: ", 6);
			queue(s, s.received.data(), s.received.size());
		} else if (s.mode == QuicTestMode::Bulk) {
			std::vector<std::uint8_t> bulk(s.bulk_len);
			for (std::size_t i = 0; i < s.bulk_len; i++) {
				bulk[i] = static_cast<std::uint8_t>(i % 251);
			}
			queue(s, bulk.data(), bulk.size());
		} // QuicTestMode::Empty: only the FIN
		s.tx_fin = true;
	}
	return 0;
}

ngtcp2_conn *get_conn(ngtcp2_crypto_conn_ref *conn_ref)
{
	return static_cast<QuicTestServer *>(conn_ref->user_data)->conn;
}

bool accept_connection(QuicTestServer &s, const std::uint8_t *pkt, std::size_t len)
{
	ngtcp2_pkt_hd hd;
	if (ngtcp2_accept(&hd, pkt, len) != 0) {
		return false;
	}
	void *native_handle;
	s.tls_session = quic_test_tls_session_new(s.tls, &s.conn_ref, &native_handle);
	if (s.tls_session == nullptr) {
		return false;
	}

	const ngtcp2_path path = make_path(s);
	ngtcp2_callbacks callbacks{};
	callbacks.recv_client_initial = ngtcp2_crypto_recv_client_initial_cb;
	callbacks.recv_crypto_data = ngtcp2_crypto_recv_crypto_data_cb;
	callbacks.encrypt = ngtcp2_crypto_encrypt_cb;
	callbacks.decrypt = ngtcp2_crypto_decrypt_cb;
	callbacks.hp_mask = ngtcp2_crypto_hp_mask_cb;
	callbacks.update_key = ngtcp2_crypto_update_key_cb;
	callbacks.delete_crypto_aead_ctx = ngtcp2_crypto_delete_crypto_aead_ctx_cb;
	callbacks.delete_crypto_cipher_ctx = ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
	callbacks.get_path_challenge_data = ngtcp2_crypto_get_path_challenge_data_cb;
	callbacks.version_negotiation = ngtcp2_crypto_version_negotiation_cb;
	callbacks.rand = rand_cb;
	callbacks.get_new_connection_id = get_new_connection_id_cb;
	callbacks.handshake_completed = handshake_completed_cb;
	callbacks.stream_open = stream_open_cb;
	callbacks.recv_stream_data = recv_stream_data_cb;

	ngtcp2_settings settings;
	ngtcp2_settings_default(&settings);
	settings.initial_ts = now_ns();
	settings.max_tx_udp_payload_size = kMaxUdpPayload;
	ngtcp2_transport_params params;
	ngtcp2_transport_params_default(&params);
	params.initial_max_streams_bidi = 1;
	params.initial_max_stream_data_bidi_remote = s.stream_window != 0 ? s.stream_window : 256 * 1024;
	params.initial_max_data = 1024 * 1024;
	params.max_idle_timeout = 30 * NGTCP2_SECONDS;
	params.original_dcid = hd.dcid;
	params.original_dcid_present = 1;
	params.stateless_reset_token_present = 1;
	quic_test_tls_random(params.stateless_reset_token, sizeof(params.stateless_reset_token));
	ngtcp2_cid scid{};
	scid.datalen = 8;
	quic_test_tls_random(scid.data, scid.datalen);

	if (ngtcp2_conn_server_new(&s.conn, &hd.scid, &scid, &path, hd.version, &callbacks, &settings, &params, nullptr, &s)
		!= 0) {
		return false;
	}
	ngtcp2_conn_set_tls_native_handle(s.conn, native_handle);
	return true;
}

// The server thread. It does not use the assertions of doctest, a failure closes the connection.
void server_thread(QuicTestServer &s)
{
	int fd;
	(void)scion_getsockfd(s.socket, &fd);

	while (!s.stop) {
		int timeout = 10;
		if (s.conn != nullptr && !s.closed) {
			const ngtcp2_tstamp expiry = ngtcp2_conn_get_expiry(s.conn);
			const ngtcp2_tstamp now = now_ns();
			if (expiry <= now) {
				timeout = 0;
			} else if ((expiry - now) / 1000000 < static_cast<std::uint64_t>(timeout)) {
				timeout = static_cast<int>((expiry - now) / 1000000);
			}
		}
		pollfd pfd{ fd, POLLIN, 0 };
		(void)poll(&pfd, 1, timeout);

		for (;;) {
			std::array<std::uint8_t, 2048> buf;
			sockaddr_storage from;
			socklen_t from_len = sizeof(from);
			scion_ia ia;
			const ssize_t n = scion_recvfrom(s.socket, buf.data(), buf.size(), MSG_DONTWAIT,
				reinterpret_cast<sockaddr *>(&from), &from_len, &ia, nullptr);
			if (n <= 0) {
				break;
			}
			if (s.closed || (s.handshake_done && s.drop_every > 0 && ++s.received_packets % s.drop_every == 0)) {
				continue;
			}
			if (s.conn == nullptr) {
				std::memcpy(&s.remote, &from, from_len);
				s.remote_len = from_len;
				s.remote_ia = ia;
				if (!accept_connection(s, buf.data(), static_cast<std::size_t>(n))) {
					continue;
				}
			}
			const ngtcp2_path path = make_path(s);
			ngtcp2_pkt_info pi{};
			if (ngtcp2_conn_read_pkt(s.conn, &path, &pi, buf.data(), static_cast<std::size_t>(n), now_ns()) != 0) {
				close_connection(s); // also covers a failed handshake: sends the TLS alert
			}
		}
		if (s.conn == nullptr || s.closed) {
			continue;
		}
		if (ngtcp2_conn_get_expiry(s.conn) <= now_ns() && ngtcp2_conn_handle_expiry(s.conn, now_ns()) != 0) {
			s.closed = true;
			continue;
		}
		if (s.mode == QuicTestMode::Close && s.handshake_done) {
			write_packets(s); // deliver HANDSHAKE_DONE first
			close_connection(s);
			continue;
		}
		write_packets(s);
	}
}

} // namespace

std::string quic_test_read_file(const char *name)
{
	std::FILE *f = std::fopen((std::string(QUIC_TEST_DATA_DIR) + "/" + name).c_str(), "rb");
	if (f == nullptr) {
		return {};
	}
	std::string data;
	std::array<char, 1024> buf;
	std::size_t len;
	while ((len = std::fread(buf.data(), 1, buf.size(), f)) > 0) {
		data.append(buf.data(), len);
	}
	const bool failed = std::ferror(f) != 0;
	(void)std::fclose(f);
	return failed ? std::string() : data;
}

void QuicTestServer::start(struct scion_network *network)
{
	stream_id = -1;
	conn_ref.get_conn = get_conn;
	conn_ref.user_data = this;
	tls = quic_test_tls_new();
	REQUIRE(tls != nullptr);

	REQUIRE(scion_socket(&socket, SCION_AF_INET, SCION_SOCK_DGRAM, SCION_PROTO_UDP, network) == 0);
	sockaddr_in bind_addr{};
	bind_addr.sin_family = AF_INET;
	bind_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	REQUIRE(scion_bind(socket, reinterpret_cast<const sockaddr *>(&bind_addr), sizeof(bind_addr)) == 0);
	socklen_t len = sizeof(addr);
	REQUIRE(scion_getsockname(socket, reinterpret_cast<sockaddr *>(&addr), &len, nullptr) == 0);
	std::memcpy(&local, &addr, sizeof(addr));
	local_len = sizeof(addr);

	thread = std::thread(server_thread, std::ref(*this));
}

void QuicTestServer::stop_server()
{
	stop = true;
	if (thread.joinable()) {
		thread.join();
	}
	if (conn != nullptr) {
		ngtcp2_conn_del(conn);
		conn = nullptr;
	}
	if (tls_session != nullptr) {
		quic_test_tls_session_free(tls_session);
		tls_session = nullptr;
	}
	quic_test_tls_free(tls);
	tls = nullptr;
	if (socket != nullptr) {
		(void)scion_close(socket);
		socket = nullptr;
	}
	tx.clear();
}

QuicTestServer::~QuicTestServer()
{
	stop_server();
}
