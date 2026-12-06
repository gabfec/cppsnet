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

/**
 * @file scion.hpp
 *
 * The C++ API of the cppsnet library (C++23, namespace scion::api).
 *
 * The types own what they create and free it when they are destroyed (RAII), they can be moved but not copied. No
 * function throws: the functions that can fail return a scion::api::Result, a std::expected with a scion::api::Error.
 *
 * A program loads the Topology of its AS, creates a Network with it and opens a Socket of the network:
 * @code
 * auto topology = scion::api::Topology::from_file("topology.json");
 * if (!topology) {
 *     std::printf("%s\n", scion::api::error_message(topology.error()));
 * }
 * auto network = scion::api::Network::create(std::move(*topology));
 * auto socket = scion::api::Socket::open(*network, scion::api::AddressFamily::Ipv4);
 * @endcode
 *
 * The network must outlive the sockets of it. The C API (scion/scion.h) is the same library, see there for the details
 * of the behaviour.
 */

#pragma once

#include <chrono>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <iterator>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <variant>
#include <vector>

#include <netinet/in.h>
#include <sys/socket.h>

// The types of the library behind the API, which the C API declares too.
struct scion_topology;
struct scion_network;
struct scion_path;
struct scion_path_collection;
struct scion_socket;

/**
 * The C++ API of the cppsnet library. It is a namespace of its own, the namespace scion holds the internals of the
 * library.
 */
namespace scion::api
{

namespace detail
{
struct Access;
struct SocketCallbacks;
} // namespace detail

namespace quic
{
class Connection;
} // namespace quic

// ---------------------------------------------------------------------------------------------------------------------
// Errors

/**
 * The errors of the library. The values are the ones of the error codes of the C API (SCION_ERR_* of scion/scion.h).
 * The errors below -200 are internal errors.
 */
enum class Error : int {
	/** Something went wrong. */
	Generic = -1,
	/** Memory allocation failed. */
	MemAllocFail = -2,
	/** No paths to the destination were found. */
	NoPaths = -3,
	/** The buffer provided was not large enough. */
	BufTooSmall = -4,
	/** Encountered an unsupported address family. */
	AddrFamilyUnknown = -5,
	/** The maximum SCION header length was exceeded. */
	MaxHdrLenExceeded = -6,
	/** The file provided was not found. */
	FileNotFound = -7,
	/** The topology is invalid. */
	TopologyInvalid = -8,
	/** The address has another address family than the socket. */
	AddrFamilyMismatch = -9,
	/** The network has another address family than the socket. */
	NetworkAddrFamilyMismatch = -10,
	/** The protocol is not supported. */
	ProtoUnknown = -11,
	/** The socket is not connected. */
	NotConnected = -12,
	/** The destination of the path is not the destination of the packet. */
	DstMismatch = -13,
	/** The ISD-AS string is invalid. */
	InvalidIsdAsStr = -14,
	/** The operation is non-blocking and there is nothing to receive, or the receive timeout expired. */
	WouldBlock = -15,
	/** The address is invalid. */
	AddrInvalid = -16,
	/** The socket is already bound. */
	AlreadyBound = -17,
	/** The flag is not implemented by the library. */
	FlagNotImplemented = -18,
	/** The flag is not supported by the OS. */
	FlagNotSupported = -19,
	/** Sending failed unexpectedly. */
	SendFail = -20,
	/** Receiving failed unexpectedly. */
	RecvFail = -21,
	/** The address is already in use. */
	AddrInUse = -22,
	/** The address is not available. */
	AddrNotAvailable = -23,
	/** The output queue of the socket is full. */
	OutputQueueFull = -24,
	/** The socket option is invalid. */
	SockOptInvalid = -25,
	/** The address buffer is too small. */
	AddrBufTooSmall = -26,
	/** The path has expired and needs to be refreshed. */
	PathExpired = -27,
	/** The socket is not bound. */
	NotBound = -28,
	/** The operation needs a socket of a network. */
	NetworkUnknown = -29,
	/** The message is too large. */
	MsgTooLarge = -30,
	/** The source address of the socket is unknown, the socket has to be bound to an address. */
	SrcAddrUnknown = -31,
	/** Bootstrapping failed. */
	BootstrappingFail = -32,
	/** The socket type is not supported. */
	SockTypeUnknown = -33,
	/** The protocol is not compatible with the socket type. */
	ProtoIncompatible = -34,
	/** An index is out of range. */
	IndexOutOfRange = -35,
	/** There is no timestamp, no packet was sent yet. */
	NoTimestamp = -36,
	/** The operation is not supported by the platform or the network interface. */
	NotSupported = -37,
	/** The operation needs privileges that the process does not have. */
	PermissionDenied = -38,
	/** The control message is not implemented. */
	ControlMsgNotImplemented = -39,
	/** The connection to the control plane (the control service or the endhost API) failed. */
	ControlServiceConnectFail = -40,
	/** The request to the control plane failed, or the control plane did not answer it. */
	ControlServiceRequestFail = -41,
	/** The response of the control plane is invalid. */
	ControlServiceResponseInvalid = -42,
	/** The control plane answered with an error. */
	ControlServiceError = -43,
	/** The TLS setup failed (QUIC). */
	TlsSetupFail = -44,
	/** The QUIC handshake failed. */
	QuicHandshakeFail = -45,
	/** The QUIC connection was closed or failed. */
	QuicClosed = -46,
	/** The operation timed out. */
	Timeout = -47,
	/** A TRC is invalid. */
	TrcInvalid = -48,
	// Internal errors
	NotEnoughData = -201,
	PacketFieldInvalid = -202,
	MetaHdrInvalid = -204,
	PathTypeInvalid = -205,
	ScmpCodeInvalid = -206,
	CertInvalid = -207,
	CertChainUnverified = -208,
	SignatureInvalid = -209,
};

/** The description of an error, for example "would block". Never nullptr. */
[[nodiscard]] const char *error_message(Error error) noexcept;

/** The result of a function that can fail: the value, or the error. */
template <class T> using Result = std::expected<T, Error>;

/** A view of the bytes of a string, for the data of a packet. */
[[nodiscard]] inline std::span<const std::byte> as_bytes(std::string_view text) noexcept
{
	return std::as_bytes(std::span<const char>(text.data(), text.size()));
}

// ---------------------------------------------------------------------------------------------------------------------
// Addresses

/** An ISD-AS, the identifier of an AS: the ISD number (16 bits) and the AS number (48 bits). */
class Ia
{
  public:
	/** The ISD-AS 0-0. */
	constexpr Ia() noexcept = default;

	/** The ISD-AS of a 64 bit value, for example 0x1ff0000000110 for 1-ff00:0:110. */
	constexpr explicit Ia(std::uint64_t value) noexcept : value_(value)
	{
	}

	/** The ISD-AS of an ISD number and an AS number (the AS number is cut to 48 bits). */
	[[nodiscard]] static constexpr Ia from_isd_as(std::uint16_t isd, std::uint64_t as_number) noexcept
	{
		return Ia((static_cast<std::uint64_t>(isd) << 48) | (as_number & kAsMask));
	}

	/** Parses an ISD-AS like "1-ff00:0:110" or "1-64496". Error::InvalidIsdAsStr if it is invalid. */
	[[nodiscard]] static Result<Ia> parse(std::string_view text);

	[[nodiscard]] constexpr std::uint64_t value() const noexcept
	{
		return value_;
	}

	[[nodiscard]] constexpr std::uint16_t isd() const noexcept
	{
		return static_cast<std::uint16_t>(value_ >> 48);
	}

	[[nodiscard]] constexpr std::uint64_t as_number() const noexcept
	{
		return value_ & kAsMask;
	}

	/** The text of the ISD-AS, for example "1-ff00:0:110". */
	[[nodiscard]] std::string to_string() const;

	friend constexpr auto operator<=>(Ia, Ia) noexcept = default;

  private:
	static constexpr std::uint64_t kAsMask = (std::uint64_t{ 1 } << 48) - 1;

	std::uint64_t value_ = 0;
};

/** The address families of the underlay. */
enum class AddressFamily : int {
	Ipv4 = AF_INET,
	Ipv6 = AF_INET6,
};

/** An IP address and a port, the address of a host in an AS. */
class SocketAddress
{
  public:
	/** An empty address, which has no address family. */
	SocketAddress() noexcept = default;

	/**
	 * Parses an IPv4 address like "127.0.0.1" or an IPv6 address like "fd00:f00d:cafe::7f00:55". Error::AddrInvalid if
	 * it is neither.
	 */
	[[nodiscard]] static Result<SocketAddress> parse(std::string_view ip, std::uint16_t port);

	/** The wildcard address of an address family ("0.0.0.0" or "::"). */
	[[nodiscard]] static SocketAddress any(AddressFamily family, std::uint16_t port = 0) noexcept;

	/**
	 * Copies a struct sockaddr_in or sockaddr_in6. Error::AddrFamilyUnknown for another address family,
	 * Error::AddrInvalid if the length does not fit the address family.
	 */
	[[nodiscard]] static Result<SocketAddress> from_native(const sockaddr *address, socklen_t length);

	/** The address family, std::nullopt for an empty address. */
	[[nodiscard]] std::optional<AddressFamily> family() const noexcept;

	/** The port, 0 for an empty address. */
	[[nodiscard]] std::uint16_t port() const noexcept;

	/** The text of the address, for example "127.0.0.1:31000" or "[::1]:31000", "" for an empty address. */
	[[nodiscard]] std::string to_string() const;

	/** The address as a struct sockaddr, for the functions of the OS. */
	[[nodiscard]] const sockaddr *native() const noexcept
	{
		return reinterpret_cast<const sockaddr *>(&storage_);
	}

	/** The length of native(), 0 for an empty address. */
	[[nodiscard]] socklen_t native_length() const noexcept
	{
		return length_;
	}

	friend bool operator==(const SocketAddress &a, const SocketAddress &b) noexcept;

  private:
	sockaddr_storage storage_{};
	socklen_t length_ = 0;
};

// ---------------------------------------------------------------------------------------------------------------------
// Topology and network

/**
 * The topology of the local AS: its ISD-AS, its border routers and the API of its control plane, which the function
 * that creates the topology chooses: the control service with a topology file (from_file()), or the endhost API
 * (from_endhost_api()).
 */
class Topology
{
  public:
	/**
	 * Loads a topology.json file, whose networks use the control service of the AS. Error::FileNotFound or
	 * Error::TopologyInvalid on failure.
	 */
	[[nodiscard]] static Result<Topology> from_file(std::string_view path);

	/**
	 * Creates the topology with the endhost API of the local AS, which tells the topology the routers of the AS, and
	 * which the networks of the topology fetch the paths from (unary ConnectRPC calls over HTTP/1.1).
	 *
	 * @param url The URL of the endhost API, "https://<host>[:<port>][/<prefix>]" (port 443 by default) or
	 * "http://<host>[:<port>][/<prefix>]" (port 80 by default). The host is an IPv4 address, an IPv6 address in
	 * brackets, or a name.
	 * @param ia The local AS, or Ia() (0-0) if the endhost API serves only one AS.
	 * @return The topology, Error::AddrInvalid for an invalid URL, Error::ControlServiceConnectFail if the name of the
	 * host has no address, cannot be looked up (for example without a DNS server), or the endhost API cannot be
	 * reached, or if the TLS handshake with an https endhost API fails, Error::FileNotFound if the CA certificates of the
	 * system cannot be read, Error::TopologyInvalid if the endhost API does not serve the AS, or serves several ASes and
	 * ia is 0-0, or the other errors of the request.
	 *
	 * @note An https endhost API is verified with the CA certificates of the system, see
	 * scion_topology_from_endhost_api(). An http URL does not authenticate the endhost API, which must then be reached
	 * over a trusted network, such as the loopback interface of the host.
	 * @see [SCION Endhost API](https://docs.scion.org/en/latest/dev/design/endhost-api.html)
	 */
	[[nodiscard]] static Result<Topology> from_endhost_api(std::string_view url, Ia ia = {});

	/**
	 * Creates the topology with the endhost API of the local AS, like from_endhost_api(url, ia), but verifies the
	 * certificate of an https endhost API with the CA certificates of a PEM file instead of those of the system, for
	 * example with the CA of a private PKI (scion_topology_from_endhost_api_with_ca()).
	 *
	 * @param ca_file The path of a PEM file with one or more CA certificates, the only trust anchors of the TLS
	 * connections to the endhost API. It is read once, and is not used for an http URL.
	 * @return The errors of from_endhost_api(url, ia), and Error::FileNotFound if the file of an https URL cannot be
	 * read, or Error::TlsSetupFail if it has no valid certificate.
	 */
	[[nodiscard]] static Result<Topology> from_endhost_api(std::string_view url, Ia ia, std::string_view ca_file);

	/** The ISD-AS of the local AS. */
	[[nodiscard]] Ia local_ia() const noexcept;

	/** The address family of the addresses of the border routers (and of the control service). */
	[[nodiscard]] AddressFamily address_family() const noexcept;

	/** Whether the local AS is a core AS. */
	[[nodiscard]] bool is_core() const noexcept;

  private:
	friend struct detail::Access;

	struct Deleter {
		void operator()(::scion_topology *topology) const noexcept;
	};

	// from_endhost_api() with the CA certificates of a file, or of the system if it is nullptr
	[[nodiscard]] static Result<Topology> endhost_api_topology(std::string_view url, Ia ia, const char *ca_file);

	explicit Topology(std::unique_ptr<::scion_topology, Deleter> topology) noexcept : topology_(std::move(topology))
	{
	}

	std::unique_ptr<::scion_topology, Deleter> topology_;
};

/**
 * Bootstraps the end host: finds the topology of the local network with DNS and stores it in a file (only the DNS
 * method is supported). Error::BootstrappingFail on failure, and always on the ESP32, which has no bootstrapper.
 */
[[nodiscard]] Result<void> bootstrap(std::string_view topology_path);

class PathCollection;

/** Options of fetching paths. */
struct FetchOptions {
	/** Print what the control plane answers to stdout. */
	bool debug = false;
};

/**
 * The SCION network of the local AS. It fetches the paths to other ASes from the control plane, and sockets are
 * opened in it. It must outlive its sockets.
 */
class Network
{
  public:
	/** Creates the network of a topology. */
	[[nodiscard]] static Result<Network> create(Topology topology);

	/**
	 * Loads the TRCs of a directory (its files with the extension .trc): the network then verifies the paths and leaves
	 * out those that cannot be verified. A network without TRCs uses the paths unverified. Error::FileNotFound if the
	 * directory or a file cannot be read, Error::TrcInvalid if a file is not a valid TRC.
	 */
	[[nodiscard]] Result<void> load_trcs(std::string_view directory);

	[[nodiscard]] const Topology &topology() const noexcept
	{
		return topology_;
	}

	/** The ISD-AS of the local AS. */
	[[nodiscard]] Ia local_ia() const noexcept
	{
		return topology_.local_ia();
	}

	/** The address family of the network, sockets of the network must have it. */
	[[nodiscard]] AddressFamily address_family() const noexcept
	{
		return topology_.address_family();
	}

	/**
	 * Fetches the paths from the local AS to an AS. The paths to the local AS are one empty path. No policy is
	 * applied.
	 */
	[[nodiscard]] Result<PathCollection> fetch_paths(Ia destination, FetchOptions options = {}) const;

  private:
	friend struct detail::Access;

	struct Deleter {
		void operator()(struct ::scion_network *network) const noexcept;
	};

	Network(Topology topology, std::unique_ptr<struct ::scion_network, Deleter> network) noexcept
		: topology_(std::move(topology)), network_(std::move(network))
	{
	}

	// The network points to the topology, which is destroyed after it
	Topology topology_;
	std::unique_ptr<struct ::scion_network, Deleter> network_;
};

// ---------------------------------------------------------------------------------------------------------------------
// Paths

/** An interface of an AS on a path. */
struct PathInterface {
	/** The identifier of the interface. */
	std::uint64_t id = 0;
	/** The AS of the interface. */
	Ia ia;

	friend bool operator==(const PathInterface &, const PathInterface &) = default;
};

/**
 * A reference to a path, for example a path of a PathCollection or a Path. It does not own the path, which must
 * outlive it. Two views are equal if they refer to the same path.
 */
class PathView
{
  public:
	/** The source AS of the path. */
	[[nodiscard]] Ia source() const noexcept;

	/** The destination AS of the path. */
	[[nodiscard]] Ia destination() const noexcept;

	/** Whether it is the empty path within the local AS. */
	[[nodiscard]] bool is_empty() const noexcept;

	/**
	 * The number of hops (ASes) of the path. 0 for the empty path and for a path without metadata (the path of a
	 * received packet).
	 */
	[[nodiscard]] std::size_t hop_count() const noexcept;

	/** Whether a socket received an SCMP error that reported the path as down. */
	[[nodiscard]] bool is_down() const noexcept;

	/** Whether the path has metadata. Paths of the control plane have it, paths of received packets do not. */
	[[nodiscard]] bool has_metadata() const noexcept;

	/** The MTU of the path in bytes, 0 if the path has no metadata. */
	[[nodiscard]] std::uint32_t mtu() const noexcept;

	/** The expiry time of the path, the epoch if the path has no metadata. */
	[[nodiscard]] std::chrono::sys_seconds expiry() const noexcept;

	/** The ASes of the path, in order. Empty if the path has no metadata. */
	[[nodiscard]] std::vector<Ia> ases() const;

	/**
	 * The interfaces of the path: pairs of the interface the path leaves an AS at and the interface it enters the next
	 * AS at. Empty if the path has no metadata.
	 */
	[[nodiscard]] std::vector<PathInterface> interfaces() const;

	/** Prints the path to stdout, for example "Hops: [1-ff00:0:110 2>1 1-ff00:0:111] MTU: 1280". */
	void print() const;

	/** Prints the metadata of the path to stdout. */
	void print_metadata() const;

	friend bool operator==(PathView, PathView) noexcept = default;

  private:
	friend struct detail::Access;

	explicit PathView(::scion_path *path) noexcept : path_(path)
	{
	}

	::scion_path *path_;
};

/** A path that is owned by the program, for example a path that a packet is received on. */
class Path
{
  public:
	/**
	 * Creates an empty path, in which Socket::receive_from() stores the path of a packet. It has room for any path, so
	 * receiving does not allocate memory.
	 */
	[[nodiscard]] static Result<Path> create();

	[[nodiscard]] PathView view() const noexcept;

	operator PathView() const noexcept
	{
		return view();
	}

	/** Reverses the path, to answer a packet over the path it came with. The metadata is dropped. */
	[[nodiscard]] Result<void> reverse();

	/**
	 * Makes the border router of an interface of the path process the SCMP message sent along it (traceroute).
	 * interface_index indexes PathView::interfaces(). Error::IndexOutOfRange if the path has no such interface.
	 */
	[[nodiscard]] Result<void> set_router_alert(std::size_t interface_index);

  private:
	friend struct detail::Access;

	struct Deleter {
		void operator()(::scion_path *path) const noexcept;
	};

	explicit Path(std::unique_ptr<::scion_path, Deleter> path) noexcept : path_(std::move(path))
	{
	}

	std::unique_ptr<::scion_path, Deleter> path_;
};

/**
 * The paths to a destination, the most preferred first. A collection that Network::fetch_paths() returns owns its
 * paths. A path policy and a path selector get the collection of a socket, which the socket owns.
 */
class PathCollection
{
  public:
	/** A predicate of a path. */
	using Predicate = std::function<bool(PathView path)>;
	/** Whether a path comes before another path. */
	using Less = std::function<bool(PathView a, PathView b)>;

	/** An iterator over the paths, it yields PathViews. */
	class Iterator
	{
	  public:
		using iterator_category = std::forward_iterator_tag;
		using value_type = PathView;
		using difference_type = std::ptrdiff_t;
		using reference = PathView;

		Iterator() noexcept = default;

		[[nodiscard]] PathView operator*() const noexcept
		{
			return (*collection_)[index_];
		}

		Iterator &operator++() noexcept
		{
			index_++;
			return *this;
		}

		Iterator operator++(int) noexcept
		{
			Iterator previous = *this;
			index_++;
			return previous;
		}

		friend bool operator==(const Iterator &, const Iterator &) noexcept = default;

	  private:
		friend class PathCollection;

		Iterator(const PathCollection *collection, std::size_t index) noexcept : collection_(collection), index_(index)
		{
		}

		const PathCollection *collection_ = nullptr;
		std::size_t index_ = 0;
	};

	PathCollection(PathCollection &&other) noexcept;
	PathCollection &operator=(PathCollection &&other) noexcept;
	PathCollection(const PathCollection &) = delete;
	PathCollection &operator=(const PathCollection &) = delete;
	~PathCollection();

	[[nodiscard]] std::size_t size() const noexcept;

	[[nodiscard]] bool empty() const noexcept
	{
		return size() == 0;
	}

	/** The path at an index, which must be smaller than size(). */
	[[nodiscard]] PathView operator[](std::size_t index) const noexcept;

	[[nodiscard]] Iterator begin() const noexcept
	{
		return { this, 0 };
	}

	[[nodiscard]] Iterator end() const noexcept
	{
		return { this, size() };
	}

	/** The first path, std::nullopt if the collection is empty. */
	[[nodiscard]] std::optional<PathView> front() const noexcept;

	/** The first path that matches a predicate, std::nullopt if none does. */
	[[nodiscard]] std::optional<PathView> find(const Predicate &predicate) const;

	/**
	 * Removes the first path and returns it, std::nullopt if the collection is empty. Not for the collection of a
	 * socket, whose paths the socket uses.
	 */
	[[nodiscard]] std::optional<Path> pop_front();

	/** Keeps the paths that match a predicate. */
	void filter(const Predicate &keep);

	/**
	 * Sorts the paths, the path for which less() is true comes first. The order of paths that are equal is the one of
	 * the sort of the C API.
	 */
	void sort(const Less &less);

	/** Prints the paths to stdout, grouped by their number of hops. Prints nothing if the collection is empty. */
	void print() const;

  private:
	friend struct detail::Access;

	PathCollection(::scion_path_collection *paths, bool owned) noexcept : paths_(paths), owned_(owned)
	{
	}

	::scion_path_collection *paths_;
	bool owned_;
};

/**
 * A path policy: decides which of the paths to a destination a socket may use, and which it prefers. It filters and
 * sorts the paths in place, the most preferred first.
 */
using Policy = std::function<void(PathCollection &paths)>;

/** The path policies of the library. */
namespace policy
{

/** Prefers paths with few hops, the default policy of a socket. */
[[nodiscard]] Policy least_hops();

/** Prefers paths with a high MTU. */
[[nodiscard]] Policy highest_mtu();

/** Prefers paths with a low latency. */
[[nodiscard]] Policy lowest_latency();

/** Prefers paths with a high bandwidth. */
[[nodiscard]] Policy highest_bandwidth();

/** Only allows paths with at least an MTU. */
[[nodiscard]] Policy min_mtu(std::uint32_t mtu);

} // namespace policy

/**
 * A path selector: chooses the path of each packet that a connected socket sends, among the paths the policy allows
 * (the most preferred first). It gets the path of the previous packet, std::nullopt if there was none or it is not
 * available anymore, and returns one of the paths, or std::nullopt if the packet cannot be sent. The paths must not be
 * used after the next call, they are replaced when they are refreshed.
 */
using Selector = std::function<std::optional<PathView>(const PathCollection &paths, std::optional<PathView> current)>;

// ---------------------------------------------------------------------------------------------------------------------
// SCMP

/** The types of SCMP messages. The types below 128 are errors. */
enum class ScmpType : std::uint8_t {
	DestinationUnreachable = 1,
	PacketTooBig = 2,
	ParameterProblem = 4,
	ExternalInterfaceDown = 5,
	InternalConnectivityDown = 6,
	EchoRequest = 128,
	EchoReply = 129,
	TracerouteRequest = 130,
	TracerouteReply = 131,
};

/** An SCMP error message that a socket received. */
struct ScmpError {
	/** The information of a packet too big message. */
	struct PacketTooBig {
		/** The maximum size of a SCION packet that fits the next-hop link. */
		std::uint16_t mtu = 0;
	};
	/** The information of a parameter problem message. */
	struct ParameterProblem {
		/** The byte offset in the offending packet where the error was detected. */
		std::uint16_t pointer = 0;
	};
	/** The information of an external interface down message. */
	struct ExternalInterfaceDown {
		/** The AS of the router that sent the message. */
		Ia ia;
		/** The interface of the external link that is down. */
		std::uint64_t interface = 0;
	};
	/** The information of an internal connectivity down message. */
	struct InternalConnectivityDown {
		/** The AS of the router that sent the message. */
		Ia ia;
		/** The interface on which the packet entered the AS. */
		std::uint64_t ingress_interface = 0;
		/** The interface on which the packet was supposed to leave the AS. */
		std::uint64_t egress_interface = 0;
	};

	ScmpType type = ScmpType::DestinationUnreachable;
	/** The code, its meaning depends on the type. */
	std::uint8_t code = 0;
	/** The information of the type, std::monostate for a type without information (destination unreachable). */
	std::variant<std::monostate, PacketTooBig, ParameterProblem, ExternalInterfaceDown, InternalConnectivityDown> info;
	/** As much of the offending packet as fit into the message. Only valid while the handler runs. */
	std::span<const std::byte> packet;

	/** The text of the error, for example "SCMP error: destination unreachable (port unreachable)". */
	[[nodiscard]] std::string to_string() const;
};

/** A function that a socket calls with each SCMP error message that it receives. */
using ScmpErrorHandler = std::function<void(const ScmpError &error)>;

// ---------------------------------------------------------------------------------------------------------------------
// Timestamps

/** The clock a timestamp was taken with. A higher level is closer to the moment the packet was on the wire. */
enum class TimestampLevel : int {
	/** Taken in user space with the system clock. */
	User = 0,
	/** Taken by the kernel with the system clock (Linux only). */
	Kernel = 1,
	/**
	 * Taken by the network card with its own clock. Only the difference of two hardware timestamps of the same network
	 * card is meaningful.
	 */
	Hardware = 2,
};

/** A timestamp of a packet. */
struct Timestamp {
	TimestampLevel level = TimestampLevel::User;
	/** The time since the epoch of the clock (the Unix epoch for the system clock). */
	std::chrono::nanoseconds time{};
};

/**
 * Enables or disables hardware timestamping of a network interface, for example "eth0", for all programs. Needs the
 * privilege to administer the network (Error::PermissionDenied). Error::NotSupported if the platform or the network
 * card has no hardware timestamps, Error::AddrNotAvailable if there is no such interface.
 */
[[nodiscard]] Result<void> set_hardware_timestamping(std::string_view interface_name, bool enable);

// ---------------------------------------------------------------------------------------------------------------------
// Sockets

/** The socket types. */
enum class SocketType : int {
	/** Datagrams of UDP. */
	Datagram = SOCK_DGRAM,
	/** Messages of any protocol, for example SCMP. */
	Raw = SOCK_RAW,
};

/** The protocols of a socket. */
enum class Protocol : std::uint8_t {
	Udp = 17,
	Scmp = 202,
};

/** The size and the sender of a received packet. */
struct ReceivedFrom {
	/** The number of bytes received. */
	std::size_t size = 0;
	/** The address of the sender. */
	SocketAddress address;
	/** The AS of the sender. */
	Ia ia;
};

/** The size and the timestamp of a received packet. */
struct TimestampedReceive {
	/** The number of bytes received. */
	std::size_t size = 0;
	/** The best timestamp the kernel provided, or the time it was received in user space. */
	Timestamp timestamp;
};

/**
 * A SCION socket. A socket of a network finds its paths on its own, a socket without network must be bound and needs
 * the path of each packet.
 *
 * The flags of sending (MSG_CONFIRM, MSG_DONTWAIT and MSG_MORE) and receiving (MSG_DONTWAIT and MSG_PEEK) are the ones
 * of the OS. Data that is longer than the buffers is cut.
 */
class Socket
{
  public:
	/** Opens a socket of a network. The network must outlive the socket and have the address family. */
	[[nodiscard]] static Result<Socket> open(const Network &network, AddressFamily family,
		SocketType type = SocketType::Datagram, Protocol protocol = Protocol::Udp);

	/**
	 * Opens a socket without network. It cannot be connected, must be bound before it sends and needs the path of
	 * each packet.
	 */
	[[nodiscard]] static Result<Socket> open(
		AddressFamily family, SocketType type = SocketType::Datagram, Protocol protocol = Protocol::Udp);

	Socket(Socket &&other) noexcept;
	Socket &operator=(Socket &&other) noexcept;
	Socket(const Socket &) = delete;
	Socket &operator=(const Socket &) = delete;
	/** Closes the socket. */
	~Socket();

	/** Binds the socket to an address. A socket that sends without being bound is bound to an ephemeral port. */
	[[nodiscard]] Result<void> bind(const SocketAddress &address);

	/** Connects the socket to a host in an AS and fetches the paths to it. */
	[[nodiscard]] Result<void> connect(const SocketAddress &address, Ia ia);

	/** Sends a packet to the connected host. Returns the number of bytes sent. */
	[[nodiscard]] Result<std::size_t> send(std::span<const std::byte> data, int flags = 0);

	/**
	 * Sends a packet to a host. The paths to the AS are fetched with the first packet, and cached. Returns the number
	 * of bytes sent.
	 */
	[[nodiscard]] Result<std::size_t> send_to(
		std::span<const std::byte> data, const SocketAddress &address, Ia ia, int flags = 0);

	/** Sends a packet to a host over a path, whose destination must be the AS. */
	[[nodiscard]] Result<std::size_t> send_to(
		std::span<const std::byte> data, const SocketAddress &address, Ia ia, PathView path, int flags = 0);

	/** Sends the data of several buffers as one packet to the connected host. At most 64 buffers. */
	[[nodiscard]] Result<std::size_t> send_message(std::span<const std::span<const std::byte>> buffers, int flags = 0);

	/** Receives a packet. Returns the number of bytes received. */
	[[nodiscard]] Result<std::size_t> receive(std::span<std::byte> buffer, int flags = 0);

	/** Receives a packet and returns its sender. */
	[[nodiscard]] Result<ReceivedFrom> receive_from(std::span<std::byte> buffer, int flags = 0);

	/** Receives a packet, returns its sender and stores the path it came over in path (see Path::create()). */
	[[nodiscard]] Result<ReceivedFrom> receive_from(std::span<std::byte> buffer, Path &path, int flags = 0);

	/** Receives a packet into several buffers, in order. At most 64 buffers. Returns the number of bytes received. */
	[[nodiscard]] Result<std::size_t> receive_message(std::span<const std::span<std::byte>> buffers, int flags = 0);

	/**
	 * Receives a packet and returns its timestamp: the best timestamp the kernel provided that is not above the level
	 * of the socket (see set_timestamp_level()), or the current time with TimestampLevel::User.
	 */
	[[nodiscard]] Result<TimestampedReceive> receive_timestamped(std::span<std::byte> buffer, int flags = 0);

	/**
	 * Sets the level of the timestamps the kernel provides for the packets of the socket (the socket option
	 * SO_TIMESTAMPING). TimestampLevel::User asks for none. Error::NotSupported if the platform cannot provide the
	 * level. Hardware timestamps need set_hardware_timestamping() for the interface.
	 */
	[[nodiscard]] Result<void> set_timestamp_level(TimestampLevel level);

	/**
	 * Gets the timestamp of the packet that was sent last: the best timestamp the kernel provided that is not above
	 * the level of the socket, or the time just before it was sent with TimestampLevel::User. Waits at most timeout for
	 * the timestamp of the kernel. Error::NoTimestamp if no packet was sent.
	 */
	[[nodiscard]] Result<Timestamp> transmit_timestamp(std::chrono::milliseconds timeout);

	/** Gets a socket option of the underlying socket, for example get_option<int>(SOL_SOCKET, SO_ERROR). */
	template <class T>
		requires std::is_trivially_copyable_v<T>
	[[nodiscard]] Result<T> get_option(int level, int name) const
	{
		T value{};
		socklen_t length = sizeof(value);
		const Result<void> result = get_option_bytes(level, name, &value, &length);
		if (!result) {
			return std::unexpected(result.error());
		}
		return value;
	}

	/** Sets a socket option of the underlying socket, for example set_option(SOL_SOCKET, SO_BROADCAST, 1). */
	template <class T>
		requires std::is_trivially_copyable_v<T>
	[[nodiscard]] Result<void> set_option(int level, int name, const T &value)
	{
		return set_option_bytes(level, name, &value, sizeof(value));
	}

	/** Prints debug information, for example the path of each packet that is sent (SCION_SO_DEBUG of the C API). */
	void set_debug(bool enable) noexcept;

	/** Whether the socket prints debug information. */
	[[nodiscard]] bool debug() const noexcept;

	/**
	 * Sets the time that receiving waits for a packet (the socket option SO_RCVTIMEO), 0 waits forever. Receiving
	 * fails with Error::WouldBlock when the time is over.
	 */
	[[nodiscard]] Result<void> set_receive_timeout(std::chrono::microseconds timeout);

	/**
	 * Sets the path policy. The cached paths are dropped, the paths of a connected socket are fetched again. An empty
	 * policy sets the default policy, policy::least_hops().
	 */
	[[nodiscard]] Result<void> set_policy(Policy policy);

	/**
	 * Sets the path selector of a connected socket. The default selector keeps using the current path for as long as
	 * possible; if it is down, it uses the first path that is not down, if all are down, the one that went down first.
	 * An empty selector sets the default selector.
	 */
	void set_selector(Selector selector);

	/** Sets the function that is called with each SCMP error that the socket receives. An empty function removes it. */
	void set_scmp_error_handler(ScmpErrorHandler handler);

	/** The address the socket is bound to. Error::NotBound if it is not bound. */
	[[nodiscard]] Result<SocketAddress> local_address() const;

	/** The AS of the socket. Error::NotBound if it is not bound, Error::NetworkUnknown without network. */
	[[nodiscard]] Result<Ia> local_ia() const;

	/** The file descriptor of the underlying UDP socket, for example to wait for packets with poll(). */
	[[nodiscard]] int native_handle() const noexcept;

  private:
	friend struct detail::Access;

	struct Deleter {
		void operator()(struct ::scion_socket *socket) const noexcept;
	};
	struct CallbacksDeleter {
		void operator()(detail::SocketCallbacks *callbacks) const noexcept;
	};

	Socket(std::unique_ptr<struct ::scion_socket, Deleter> socket,
		std::unique_ptr<detail::SocketCallbacks, CallbacksDeleter> callbacks) noexcept;

	[[nodiscard]] Result<void> get_option_bytes(int level, int name, void *value, socklen_t *length) const;
	[[nodiscard]] Result<void> set_option_bytes(int level, int name, const void *value, socklen_t length);

	// The socket calls the functions of the callbacks, which are destroyed after it
	std::unique_ptr<detail::SocketCallbacks, CallbacksDeleter> callbacks_;
	std::unique_ptr<struct ::scion_socket, Deleter> socket_;
};

} // namespace scion::api
