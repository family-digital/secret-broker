"""Name resolution, the address rules, and an HTTPS connection pinned to a checked address.

The broker resolves a host once, checks every address it got, and connects to a checked address
while sending the host name for TLS (SNI and certificate check) and in the Host header. A name
that resolves to a different address between the check and the connection (DNS rebinding) cannot
move the request, because the connection never resolves the name again.
"""

from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl
from collections.abc import Callable
from dataclasses import dataclass

from secret_broker.policy import Policy

Resolver = Callable[[str, int], list[str]]
Address = ipaddress.IPv4Address | ipaddress.IPv6Address

# Addresses of cloud instance metadata services. Reaching one needs the policy to name the exact
# address; a network that merely contains it is not enough.
METADATA = frozenset(
    ipaddress.ip_address(a)
    for a in (
        "169.254.169.254",
        "169.254.170.2",
        "fd00:ec2::254",
        "100.100.100.200",  # leak-check: allow-pattern (a metadata service address)
    )
)
NAT64 = ipaddress.ip_network("64:ff9b::/96")
# IPv4-compatible IPv6 addresses (deprecated, ::a.b.c.d), which Python counts as global.
IPV4_COMPATIBLE = ipaddress.ip_network("::/96")
# Ranges Python counts as global that name no one's machine on the internet: IPv6 site-local
# (deprecated, but still routed inside some networks).
NOT_PUBLIC = (ipaddress.ip_network("fec0::/10"),)


class AddressRefused(Exception):
    """The host resolves to an address the policy does not let the broker reach."""

    code = "private-address"


def system_resolver(host: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    seen: list[str] = []
    for info in infos:
        address = str(info[4][0]).split("%", 1)[0]
        if address not in seen:
            seen.append(address)
    return seen


def embedded_ipv4(address: Address) -> Address:
    """The IPv4 address inside an IPv6 one (mapped, compatible, NAT64, 6to4, Teredo), else the
    address."""
    if isinstance(address, ipaddress.IPv6Address):
        if address.ipv4_mapped:
            return address.ipv4_mapped
        if address in NAT64 or (address in IPV4_COMPATIBLE and int(address) > 1):
            return ipaddress.IPv4Address(int(address) & 0xFFFFFFFF)
        if address.sixtofour:
            return address.sixtofour
        if address.teredo:
            return address.teredo[1]
    return address


def address_allowed(policy: Policy, host: str, port: int, address: Address) -> bool:
    """Whether the broker may connect to `address` for `host`.

    Public addresses are allowed. Private, loopback, link-local and other non-public addresses are
    allowed only when the policy's allow_private names the host or a network that holds the
    address. A metadata address must be named exactly (a /32 or /128), never by a wider network.
    """
    inner = embedded_ipv4(address)
    names = [e.lower().rstrip(".") for e in policy.allow_private if not _network_like(e)]
    networks = [
        ipaddress.ip_network(e, strict=False) for e in policy.allow_private if _network_like(e)
    ]
    if inner in METADATA or address in METADATA:
        return any(n.num_addresses == 1 and (inner in n or address in n) for n in networks)
    public = not any(address in n for n in NOT_PUBLIC)
    if public and inner.is_global and address.is_global and not inner.is_multicast:
        return True
    host = host.lower().rstrip(".")
    named = any(n == host or (n.startswith("*.") and host.endswith(n[1:])) for n in names)
    return named or any(inner in n or address in n for n in networks)


def _network_like(entry: str) -> bool:
    try:
        ipaddress.ip_network(entry, strict=False)
    except ValueError:
        return False
    return True


def resolve_checked(policy: Policy, host: str, port: int, resolver: Resolver) -> list[str]:
    """The addresses of host that the policy lets the broker reach; refused if any is not."""
    try:
        literal = ipaddress.ip_address(host.strip("[]"))
        addresses = [str(literal)]
    except ValueError:
        addresses = resolver(host, port)
    if not addresses:
        raise AddressRefused(f"{host} did not resolve")
    for text in addresses:
        if not address_allowed(policy, host, port, ipaddress.ip_address(text)):
            raise AddressRefused(
                f"{host} resolves to a private, local or metadata address; the policy's "
                "allow_private must name it"
            )
    return addresses


def tls_context(policy: Policy) -> ssl.SSLContext:
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    if policy.ca_file:
        context.load_verify_locations(cafile=policy.ca_file)
    return context


def connect_tls(
    host: str, port: int, addresses: list[str], context: ssl.SSLContext, timeout: float
) -> ssl.SSLSocket:
    """A TLS connection to the first of the checked addresses that answers."""
    last: OSError | None = None
    for address in addresses:
        try:
            raw = socket.create_connection((address, port), timeout=timeout)
        except OSError as err:
            last = err
            continue
        try:
            return context.wrap_socket(raw, server_hostname=host)
        except Exception:
            raw.close()
            raise
    raise last or OSError(f"could not connect to {host}")


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    """An HTTPS connection to a host name, made to addresses checked beforehand."""

    def __init__(
        self, host: str, port: int, addresses: list[str], context: ssl.SSLContext, timeout: float
    ) -> None:
        super().__init__(host, port, timeout=timeout, context=context)
        self._addresses = addresses
        self._ctx = context
        self.tls_version: str | None = None
        self.cipher: str | None = None
        self.group: str | None = None

    def connect(self) -> None:
        sock = connect_tls(self.host, self.port, self._addresses, self._ctx, self.timeout or 20)
        self.sock = sock
        self.tls_version = sock.version()
        cipher = sock.cipher()
        self.cipher = cipher[0] if cipher else None
        group = getattr(sock, "group", None)  # Python 3.15 and later
        self.group = group() if callable(group) else None


@dataclass
class RawResponse:
    status: int
    reason: str
    headers: list[tuple[str, str]]
    body: bytes
    truncated: bool
    tls_version: str | None
    cipher: str | None
    group: str | None


def send(
    method: str,
    host: str,
    port: int,
    target: str,
    headers: list[tuple[str, str]],
    body: bytes | None,
    addresses: list[str],
    context: ssl.SSLContext,
    timeout: float,
    read_limit: int,
) -> RawResponse:
    """Send one request and read at most read_limit bytes of the body."""
    conn = PinnedHTTPSConnection(host, port, addresses, context, timeout)
    try:
        conn.putrequest(method, target, skip_host=True, skip_accept_encoding=True)
        conn.putheader("Host", host if port == 443 else f"{host}:{port}")
        conn.putheader("Accept-Encoding", "identity")
        for name, value in headers:
            conn.putheader(name, value)
        if body is not None:
            conn.putheader("Content-Length", str(len(body)))
        conn.endheaders(body)
        response = conn.getresponse()
        data = response.read(read_limit + 1) if method != "HEAD" else b""
        truncated = len(data) > read_limit
        return RawResponse(
            status=response.status,
            reason=response.reason,
            headers=list(response.getheaders()),
            body=data[:read_limit],
            truncated=truncated,
            tls_version=conn.tls_version,
            cipher=conn.cipher,
            group=conn.group,
        )
    finally:
        conn.close()
