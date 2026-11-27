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

// QUIC client over SCION: ngtcp2 on top of a connected SCION UDP socket, with one bidirectional stream (lib/quic/quic.c
// of csnet). The TLS library is hidden behind quic/tls.hpp.

#include <algorithm>
#include <array>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <deque>
#include <memory>
#include <new>
#include <sys/select.h>
#include <vector>

#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>

#include "scion/scion.h"
#include "scion/scion_quic.h"

#include "error.hpp"
#include "quic/quic.hpp"
#include "quic/tls.hpp"

namespace scion::quic {

namespace {

// QUIC payload that fits any SCION path: the SCION and UDP headers take ~100 bytes of a 1280+ byte MTU.
constexpr std::size_t kMaxUdpPayload = 1200;
constexpr std::size_t kScidLen = 8;
constexpr ngtcp2_duration kIdleTimeout = 300 * NGTCP2_SECONDS;
// Size of a chunk of the stream data the client sends, unless one write needs more
constexpr std::size_t kTxChunkSize = 4096;
// Number of chunks of stream data handed to ngtcp2 at once
constexpr std::size_t kTxVecs = 4;
// Flow control windows. Small, as embedded devices have little RAM; the receive buffer never exceeds kStreamWindow.
constexpr std::uint64_t kStreamWindow = 64 * 1024;
constexpr std::uint64_t kConnWindow = 128 * 1024;

/**
 * A chunk of the stream data the client sends. ngtcp2 keeps pointers to the data it sent until the server
 * acknowledges it, so the data is never moved: the buffer of a chunk stays where it is until the chunk is dropped.
 */
struct TxChunk {
	std::unique_ptr<std::uint8_t[]> data;
	std::size_t len = 0;
	std::size_t size = 0;
};

struct ConnDeleter {
	void operator()(ngtcp2_conn *conn) const noexcept
	{
		ngtcp2_conn_del(conn);
	}
};

struct SocketDeleter {
	void operator()(struct scion_socket *socket) const noexcept
	{
		(void)scion_close(socket);
	}
};

} // namespace

} // namespace scion::quic

/**
 * A QUIC connection, the type behind the opaque struct scion_quic_conn of the C API. Created with new (std::nothrow)
 * by scion_quic_connect() and deleted by scion_quic_close().
 */
struct scion_quic_conn {
	std::unique_ptr<struct scion_socket, scion::quic::SocketDeleter> socket;
	int fd = -1;
	sockaddr_storage local{};
	sockaddr_storage remote{};
	socklen_t local_len = 0;
	socklen_t remote_len = 0;

	ngtcp2_crypto_conn_ref conn_ref{};
	// The TLS state is destroyed after the connection, which uses it
	scion::quic::TlsPtr tls;
	std::unique_ptr<ngtcp2_conn, scion::quic::ConnDeleter> conn;
	ngtcp2_ccerr last_error{};

	/** -1 until the handshake is done. */
	std::int64_t stream_id = -1;
	/** The chunks with data that the server did not acknowledge, the first one is the oldest. */
	std::deque<scion::quic::TxChunk> tx;
	/** The number of bytes of the first chunk that the server acknowledged. */
	std::size_t tx_acked = 0;
	/** The index of the chunk with the next data to send, and the offset of the data in it. */
	std::size_t tx_send = 0;
	std::size_t tx_send_off = 0;
	bool fin_requested = false;
	bool fin_sent = false;
	/** The received stream data: rx[rx_off, rx_len) is what the application did not read. */
	std::vector<std::uint8_t> rx;
	std::size_t rx_off = 0;
	std::size_t rx_len = 0;
	bool peer_fin = false;

	bool debug = false;
	bool established = false;
	bool closed = false;
	/** Why the connection closed. */
	int error = 0;
};

namespace scion::quic {

namespace {

std::uint64_t now_ns()
{
	timespec tp;
	clock_gettime(CLOCK_MONOTONIC, &tp);
	return static_cast<std::uint64_t>(tp.tv_sec) * NGTCP2_SECONDS + static_cast<std::uint64_t>(tp.tv_nsec);
}

void log_printf(void *user_data, const char *fmt, ...)
{
	(void)user_data;
	va_list ap;
	va_start(ap, fmt);
	(void)std::vfprintf(stderr, fmt, ap);
	va_end(ap);
	(void)std::fputc('\n', stderr);
}

ngtcp2_path make_path(Conn &c)
{
	ngtcp2_path path{};
	path.local.addr = reinterpret_cast<sockaddr *>(&c.local);
	path.local.addrlen = c.local_len;
	path.remote.addr = reinterpret_cast<sockaddr *>(&c.remote);
	path.remote.addrlen = c.remote_len;
	return path;
}

void send_packet(Conn &c, const std::uint8_t *data, std::size_t len)
{
	iovec iov{ const_cast<std::uint8_t *>(data), len };
	msghdr msg{};
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	// A lost packet is recovered by QUIC, errors are not fatal here.
	(void)scion_sendmsg(c.socket.get(), &msg, 0, 0, nullptr);
}

void mark_closed(Conn &c, int error)
{
	if (!c.closed) {
		c.closed = true;
		c.error = c.established ? error : SCION_ERR_QUIC_HANDSHAKE_FAIL;
	}
}

void write_close_packet(Conn &c)
{
	std::array<std::uint8_t, kMaxUdpPayload> buf;
	ngtcp2_path_storage ps;
	ngtcp2_pkt_info pi;

	if (ngtcp2_conn_in_closing_period(c.conn.get()) || ngtcp2_conn_in_draining_period(c.conn.get())) {
		return;
	}
	ngtcp2_path_storage_zero(&ps);
	const ngtcp2_ssize n = ngtcp2_conn_write_connection_close(
		c.conn.get(), &ps.path, &pi, buf.data(), buf.size(), &c.last_error, now_ns());
	if (n > 0) {
		send_packet(c, buf.data(), static_cast<std::size_t>(n));
	}
}

void fail_conn(Conn &c, int liberr)
{
	if (c.closed) {
		return;
	}
	if (c.last_error.error_code == 0 && c.last_error.type == NGTCP2_CCERR_TYPE_TRANSPORT) {
		if (liberr == NGTCP2_ERR_CRYPTO) {
			ngtcp2_ccerr_set_tls_alert(&c.last_error, ngtcp2_conn_get_tls_alert(c.conn.get()), nullptr, 0);
		} else {
			ngtcp2_ccerr_set_liberr(&c.last_error, liberr, nullptr, 0);
		}
	}
	if (liberr != NGTCP2_ERR_DRAINING && liberr != NGTCP2_ERR_IDLE_CLOSE && liberr != NGTCP2_ERR_CLOSING) {
		write_close_packet(c);
	}
	mark_closed(c, SCION_ERR_QUIC_CLOSED);
}

// Moves the position of the data to send to the next chunk if the data of its chunk is sent
void tx_skip_sent_chunk(Conn &c)
{
	if (c.tx_send < c.tx.size() && c.tx_send_off == c.tx[c.tx_send].len && c.tx_send + 1 < c.tx.size()) {
		c.tx_send++;
		c.tx_send_off = 0;
	}
}

// Returns true if ngtcp2 sent all the queued stream data
bool tx_all_sent(const Conn &c)
{
	return c.tx.empty() || (c.tx_send + 1 == c.tx.size() && c.tx_send_off == c.tx[c.tx_send].len);
}

// Hands the queued stream data (and the FIN) to ngtcp2 and sends the resulting packets.
void flush(Conn &c)
{
	std::array<std::uint8_t, kMaxUdpPayload> buf;
	ngtcp2_path_storage ps;
	ngtcp2_pkt_info pi;
	bool stream_blocked = false;

	if (c.closed) {
		return;
	}
	ngtcp2_path_storage_zero(&ps);

	for (;;) {
		std::array<ngtcp2_vec, kTxVecs> datav;
		std::size_t datavcnt = 0;
		std::int64_t stream_id = -1;
		std::uint32_t flags = NGTCP2_WRITE_STREAM_FLAG_NONE;
		ngtcp2_ssize wdatalen = -1;

		if (!stream_blocked && c.stream_id >= 0) {
			if (!tx_all_sent(c)) {
				stream_id = c.stream_id;
				std::size_t off = c.tx_send_off;
				for (std::size_t i = c.tx_send; i < c.tx.size() && datavcnt < kTxVecs; i++) {
					datav[datavcnt].base = c.tx[i].data.get() + off;
					datav[datavcnt].len = c.tx[i].len - off;
					datavcnt++;
					off = 0;
				}
			}
			if (c.fin_requested && !c.fin_sent) {
				stream_id = c.stream_id;
				flags |= NGTCP2_WRITE_STREAM_FLAG_FIN;
			}
		}

		const ngtcp2_ssize n = ngtcp2_conn_writev_stream(c.conn.get(), &ps.path, &pi, buf.data(), buf.size(),
			&wdatalen, flags, stream_id, datav.data(), datavcnt, now_ns());
		if (n < 0) {
			if (n == NGTCP2_ERR_STREAM_DATA_BLOCKED || n == NGTCP2_ERR_STREAM_SHUT_WR) {
				stream_blocked = true;
				continue;
			}
			fail_conn(c, static_cast<int>(n));
			return;
		}
		if (wdatalen >= 0) {
			for (auto sent = static_cast<std::size_t>(wdatalen); sent > 0;) {
				const std::size_t len = std::min(sent, c.tx[c.tx_send].len - c.tx_send_off);
				c.tx_send_off += len;
				sent -= len;
				tx_skip_sent_chunk(c);
			}
			if ((flags & NGTCP2_WRITE_STREAM_FLAG_FIN) != 0 && tx_all_sent(c)) {
				c.fin_sent = true;
			}
		}
		if (n == 0) {
			return;
		}
		send_packet(c, buf.data(), static_cast<std::size_t>(n));
	}
}

void rand_cb(std::uint8_t *dest, std::size_t destlen, const ngtcp2_rand_ctx *rand_ctx)
{
	(void)rand_ctx;
	(void)tls_random(dest, destlen);
}

int get_new_connection_id_cb(
	ngtcp2_conn *conn, ngtcp2_cid *cid, std::uint8_t *token, std::size_t cidlen, void *user_data)
{
	(void)conn;
	(void)user_data;
	if (!tls_random(cid->data, cidlen) || !tls_random(token, NGTCP2_STATELESS_RESET_TOKENLEN)) {
		return NGTCP2_ERR_CALLBACK_FAILURE;
	}
	cid->datalen = cidlen;
	return 0;
}

int handshake_completed_cb(ngtcp2_conn *conn, void *user_data)
{
	auto &c = *static_cast<Conn *>(user_data);
	if (ngtcp2_conn_open_bidi_stream(conn, &c.stream_id, nullptr) != 0) {
		return NGTCP2_ERR_CALLBACK_FAILURE;
	}
	c.established = true;
	return 0;
}

int recv_stream_data_cb(ngtcp2_conn *conn, std::uint32_t flags, std::int64_t stream_id, std::uint64_t offset,
	const std::uint8_t *data, std::size_t datalen, void *user_data, void *stream_user_data)
{
	auto &c = *static_cast<Conn *>(user_data);
	(void)conn;
	(void)offset;
	(void)stream_user_data;

	if (stream_id != c.stream_id) {
		return 0;
	}
	if ((flags & NGTCP2_STREAM_DATA_FLAG_FIN) != 0) {
		c.peer_fin = true;
	}
	if (datalen == 0) { // only the FIN
		return 0;
	}
	if (c.rx_len + datalen > c.rx.size() && c.rx_off > 0) {
		// The data that was read makes room
		std::memmove(c.rx.data(), c.rx.data() + c.rx_off, c.rx_len - c.rx_off);
		c.rx_len -= c.rx_off;
		c.rx_off = 0;
	}
	if (c.rx_len + datalen > c.rx.size()) {
		// Bounded by the stream window: the window is only extended when the application reads.
		std::size_t size = c.rx.empty() ? 4096 : c.rx.size();
		while (size < c.rx_len + datalen) {
			size *= 2;
		}
		c.rx.resize(size);
	}
	std::memcpy(c.rx.data() + c.rx_len, data, datalen);
	c.rx_len += datalen;
	return 0;
}

// Drops the chunks of stream data that the server acknowledged. ngtcp2 acknowledges the data in order.
int acked_stream_data_offset_cb(ngtcp2_conn *conn, std::int64_t stream_id, std::uint64_t offset,
	std::uint64_t datalen, void *user_data, void *stream_user_data)
{
	auto &c = *static_cast<Conn *>(user_data);
	(void)conn;
	(void)offset;
	(void)stream_user_data;

	if (stream_id != c.stream_id) {
		return 0;
	}
	while (datalen > 0) {
		TxChunk &head = c.tx.front();
		const std::size_t len = static_cast<std::size_t>(std::min<std::uint64_t>(datalen, head.len - c.tx_acked));
		c.tx_acked += len;
		datalen -= len;
		if (c.tx_acked < head.len) {
			break;
		}
		if (c.tx.size() > 1) {
			c.tx.pop_front();
			c.tx_send--;
			c.tx_acked = 0;
		} else {
			// All data is acknowledged: the last chunk is used again from its start
			head.len = 0;
			c.tx_acked = 0;
			c.tx_send_off = 0;
		}
	}
	return 0;
}

ngtcp2_conn *get_conn(ngtcp2_crypto_conn_ref *conn_ref)
{
	return static_cast<Conn *>(conn_ref->user_data)->conn.get();
}

Error open_socket(Conn &c, const struct scion_network *network, const sockaddr *addr, socklen_t addrlen, scion_ia ia,
	const scion_quic_config &config)
{
	struct scion_socket *socket;
	int ret = scion_socket(
		&socket, scion_network_get_local_addr_family(network), SCION_SOCK_DGRAM, SCION_PROTO_UDP, network);
	if (ret != 0) {
		return ret;
	}
	c.socket.reset(socket);
	if (config.policy != nullptr && (ret = scion_setsockpolicy(socket, config.policy)) != 0) {
		return ret;
	}
	if (config.local_addr != nullptr && (ret = scion_bind(socket, config.local_addr, config.local_addrlen)) != 0) {
		return ret;
	}
	if ((ret = scion_connect(socket, addr, addrlen, ia)) != 0) {
		return ret;
	}
	std::memcpy(&c.remote, addr, addrlen);
	c.remote_len = addrlen;
	c.local_len = sizeof(c.local);
	if ((ret = scion_getsockname(socket, reinterpret_cast<sockaddr *>(&c.local), &c.local_len, nullptr)) != 0) {
		return ret;
	}
	return scion_getsockfd(socket, &c.fd);
}

Error connect(Conn &c, const struct scion_network *network, const sockaddr *addr, socklen_t addrlen, scion_ia ia,
	const scion_quic_config &config)
{
	c.debug = config.debug;
	ngtcp2_ccerr_default(&c.last_error);
	c.conn_ref.get_conn = get_conn;
	c.conn_ref.user_data = &c;

	Error err = open_socket(c, network, addr, addrlen, ia, config);
	if (err != kOk) {
		return err;
	}
	auto tls = tls_new(config, &c.conn_ref);
	if (!tls) {
		return tls.error();
	}
	c.tls = std::move(*tls);

	const ngtcp2_path path = make_path(c);
	ngtcp2_callbacks callbacks{};
	callbacks.client_initial = ngtcp2_crypto_client_initial_cb;
	callbacks.recv_retry = ngtcp2_crypto_recv_retry_cb;
	callbacks.version_negotiation = ngtcp2_crypto_version_negotiation_cb;
	callbacks.recv_crypto_data = ngtcp2_crypto_recv_crypto_data_cb;
	callbacks.encrypt = ngtcp2_crypto_encrypt_cb;
	callbacks.decrypt = ngtcp2_crypto_decrypt_cb;
	callbacks.hp_mask = ngtcp2_crypto_hp_mask_cb;
	callbacks.update_key = ngtcp2_crypto_update_key_cb;
	callbacks.delete_crypto_aead_ctx = ngtcp2_crypto_delete_crypto_aead_ctx_cb;
	callbacks.delete_crypto_cipher_ctx = ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
	callbacks.get_path_challenge_data = ngtcp2_crypto_get_path_challenge_data_cb;
	callbacks.rand = rand_cb;
	callbacks.get_new_connection_id = get_new_connection_id_cb;
	callbacks.handshake_completed = handshake_completed_cb;
	callbacks.recv_stream_data = recv_stream_data_cb;
	callbacks.acked_stream_data_offset = acked_stream_data_offset_cb;

	ngtcp2_settings settings;
	ngtcp2_settings_default(&settings);
	settings.initial_ts = now_ns();
	settings.max_tx_udp_payload_size = kMaxUdpPayload;
	settings.no_tx_udp_payload_size_shaping = 1;
	if (config.debug) {
		settings.log_printf = log_printf;
	}
	ngtcp2_transport_params params;
	ngtcp2_transport_params_default(&params);
	params.initial_max_streams_bidi = 0; // the server does not open streams
	params.initial_max_streams_uni = 0;
	params.initial_max_stream_data_bidi_local = kStreamWindow;
	params.initial_max_data = kConnWindow;
	params.max_idle_timeout = kIdleTimeout;
	params.max_udp_payload_size = kMaxUdpPayload;

	ngtcp2_cid dcid{};
	dcid.datalen = NGTCP2_MIN_INITIAL_DCIDLEN;
	ngtcp2_cid scid{};
	scid.datalen = kScidLen;
	if (!tls_random(dcid.data, dcid.datalen) || !tls_random(scid.data, scid.datalen)) {
		return SCION_ERR_TLS_SETUP_FAIL;
	}
	ngtcp2_conn *conn;
	if (ngtcp2_conn_client_new(
			&conn, &dcid, &scid, &path, NGTCP2_PROTO_VER_V1, &callbacks, &settings, &params, nullptr, &c)
		!= 0) {
		return SCION_ERR_MEM_ALLOC_FAIL;
	}
	c.conn.reset(conn);
	err = tls_attach(*c.tls, conn);
	if (err != kOk) {
		return err;
	}

	flush(c); // sends the Initial packet
	if (c.closed) {
		return c.error;
	}
	return kOk;
}

} // namespace

void ConnCloser::operator()(Conn *conn) const noexcept
{
	if (!conn->closed && conn->conn != nullptr) {
		flush(*conn);
		ngtcp2_ccerr_set_application_error(&conn->last_error, 0, nullptr, 0);
		write_close_packet(*conn);
	}
	delete conn;
}

Result<ConnPtr> conn_connect(const struct scion_network &network, const sockaddr *addr, socklen_t addrlen, scion_ia ia,
	const scion_quic_config &config)
{
	if (addr == nullptr || addrlen > sizeof(sockaddr_storage) || config.alpn == nullptr) {
		return fail(SCION_ERR_GENERIC);
	}
	ConnPtr c(new (std::nothrow) Conn);
	if (c == nullptr) {
		return fail(SCION_ERR_MEM_ALLOC_FAIL);
	}

	const Error ret = connect(*c, &network, addr, addrlen, ia, config);
	if (ret != kOk) {
		c->closed = true; // nothing to tell the server
		return fail(ret);
	}
	return c;
}

int conn_fd(const Conn &conn) noexcept
{
	return conn.fd;
}

int conn_timeout(const Conn &conn)
{
	if (conn.closed) {
		return 0;
	}
	const ngtcp2_tstamp expiry = ngtcp2_conn_get_expiry(conn.conn.get());
	if (expiry == UINT64_MAX) {
		return -1;
	}
	const ngtcp2_tstamp now = now_ns();
	if (expiry <= now) {
		return 0;
	}
	const std::uint64_t ms = (expiry - now + 999999) / 1000000;
	return ms > INT32_MAX ? INT32_MAX : static_cast<int>(ms);
}

Error conn_process(Conn &c)
{
	std::array<std::uint8_t, 2048> buf;

	if (c.closed) {
		return c.error;
	}
	for (;;) {
		sockaddr_storage from;
		iovec iov{ buf.data(), buf.size() };
		msghdr msg{};
		msg.msg_name = &from;
		msg.msg_namelen = sizeof(from);
		msg.msg_iov = &iov;
		msg.msg_iovlen = 1;
		const ssize_t n = scion_recvmsg(c.socket.get(), &msg, MSG_DONTWAIT, nullptr, nullptr);
		if (n < 0) {
			break; // SCION_ERR_WOULD_BLOCK, or a packet the library could not decode
		}
		const ngtcp2_path path = make_path(c);
		ngtcp2_pkt_info pi{};
		const int rv = ngtcp2_conn_read_pkt(c.conn.get(), &path, &pi, buf.data(), static_cast<std::size_t>(n), now_ns());
		if (rv != 0) {
			if (c.debug && rv != NGTCP2_ERR_DRAINING) {
				(void)std::fprintf(stderr, "scion_quic: %s\n", ngtcp2_strerror(rv));
			}
			fail_conn(c, rv);
			return c.error;
		}
	}
	if (ngtcp2_conn_get_expiry(c.conn.get()) <= now_ns()) {
		const int rv = ngtcp2_conn_handle_expiry(c.conn.get(), now_ns());
		if (rv != 0) {
			fail_conn(c, rv);
			return c.error;
		}
	}
	flush(c);
	return c.closed ? c.error : kOk;
}

Error conn_wait(Conn &conn, int timeout_ms)
{
	if (conn.closed) {
		return conn.error;
	}
	int wait = conn_timeout(conn);
	if (wait < 0 || (timeout_ms >= 0 && timeout_ms < wait)) {
		wait = timeout_ms;
	}
	fd_set rfds;
	FD_ZERO(&rfds);
	FD_SET(conn.fd, &rfds);
	timeval tv{ wait / 1000, static_cast<suseconds_t>((wait % 1000) * 1000) };
	(void)select(conn.fd + 1, &rfds, nullptr, nullptr, wait < 0 ? nullptr : &tv);
	return conn_process(conn);
}

bool conn_is_established(const Conn &conn) noexcept
{
	return conn.established && !conn.closed;
}

ssize_t conn_write(Conn &c, const void *buf, std::size_t len)
{
	if (c.closed) {
		return c.error;
	}
	if (c.fin_requested) {
		return SCION_ERR_GENERIC;
	}
	// The free space of the last chunk takes the start of the data, a new chunk the rest
	TxChunk *tail = c.tx.empty() ? nullptr : &c.tx.back();
	const std::size_t first = tail != nullptr ? std::min(len, tail->size - tail->len) : 0;
	if (first > 0) {
		std::memcpy(tail->data.get() + tail->len, buf, first);
		tail->len += first;
	}
	if (first < len) {
		const std::size_t size = std::max(len - first, kTxChunkSize);
		TxChunk chunk;
		chunk.data.reset(new (std::nothrow) std::uint8_t[size]);
		if (chunk.data == nullptr) {
			return SCION_ERR_MEM_ALLOC_FAIL;
		}
		chunk.len = len - first;
		chunk.size = size;
		std::memcpy(chunk.data.get(), static_cast<const std::uint8_t *>(buf) + first, len - first);
		c.tx.push_back(std::move(chunk));
	}
	tx_skip_sent_chunk(c);
	flush(c);
	return c.closed ? c.error : static_cast<ssize_t>(len);
}

Error conn_shutdown(Conn &conn)
{
	if (conn.closed) {
		return conn.error;
	}
	conn.fin_requested = true;
	flush(conn);
	return conn.closed ? conn.error : kOk;
}

ssize_t conn_read(Conn &c, void *buf, std::size_t len)
{
	if (c.rx_off == c.rx_len) {
		if (c.peer_fin) {
			return 0;
		}
		return c.closed ? c.error : SCION_ERR_WOULD_BLOCK;
	}
	const std::size_t n = std::min(len, c.rx_len - c.rx_off);
	std::memcpy(buf, c.rx.data() + c.rx_off, n);
	c.rx_off += n;
	if (c.rx_off == c.rx_len) {
		c.rx_off = c.rx_len = 0;
	}
	if (!c.closed) {
		// The data left the buffer: let the server send more.
		(void)ngtcp2_conn_extend_max_stream_offset(c.conn.get(), c.stream_id, n);
		ngtcp2_conn_extend_max_offset(c.conn.get(), n);
		flush(c);
	}
	return static_cast<ssize_t>(n);
}

} // namespace scion::quic

extern "C" {

int scion_quic_connect(struct scion_quic_conn **conn, struct scion_network *network, const struct sockaddr *addr,
	socklen_t addrlen, scion_ia ia, const struct scion_quic_config *config)
{
	if (conn == nullptr || network == nullptr || config == nullptr) {
		return SCION_ERR_GENERIC;
	}

	auto c = scion::quic::conn_connect(*network, addr, addrlen, ia, *config);
	if (!c) {
		return c.error();
	}
	*conn = c->release();
	return 0;
}

int scion_quic_getfd(const struct scion_quic_conn *conn, int *fd)
{
	*fd = scion::quic::conn_fd(*conn);
	return 0;
}

int scion_quic_timeout(const struct scion_quic_conn *conn)
{
	return scion::quic::conn_timeout(*conn);
}

int scion_quic_process(struct scion_quic_conn *conn)
{
	return scion::quic::conn_process(*conn);
}

int scion_quic_wait(struct scion_quic_conn *conn, int timeout_ms)
{
	return scion::quic::conn_wait(*conn, timeout_ms);
}

bool scion_quic_is_established(const struct scion_quic_conn *conn)
{
	return scion::quic::conn_is_established(*conn);
}

ssize_t scion_quic_write(struct scion_quic_conn *conn, const void *buf, size_t len)
{
	return scion::quic::conn_write(*conn, buf, len);
}

int scion_quic_shutdown(struct scion_quic_conn *conn)
{
	return scion::quic::conn_shutdown(*conn);
}

ssize_t scion_quic_read(struct scion_quic_conn *conn, void *buf, size_t len)
{
	return scion::quic::conn_read(*conn, buf, len);
}

void scion_quic_close(struct scion_quic_conn *conn)
{
	if (conn == nullptr) {
		return;
	}
	scion::quic::ConnCloser{}(conn);
}

} // extern "C"
