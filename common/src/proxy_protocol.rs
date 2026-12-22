//! PROXY-Protocol v2 (HAProxy) Encoder, Decoder & Stream Utilities.
//!
//! Enabled via the default `proxy-protocol` Cargo feature (`tokio/io-util` only).
//! Provides strict HAProxy PROXY-Protocol v2 encoding and decoding (IPv4 and IPv6
//! over TCP/UDP, `LOCAL` healthchecks, and TLV extensions), plus [`PrefixedStream`]
//! and [`accept_optional_proxy_v2`] for transparent fallback on streams that may
//! or may not carry a PROXY v2 preamble.

use std::io::Cursor;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::pin::Pin;
use std::task::{Context, Poll};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

/// The 12-byte fixed PROXY protocol v2 signature.
pub const PROXY_V2_MAGIC: [u8; 12] = [
    0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
];

/// Maximum allowed PROXY-Protocol v2 variable payload length in bytes (address block + TLVs).
pub const MAX_PROXY_V2_PAYLOAD_LEN: usize = 1024;

/// HAProxy PROXY v2 TLV type: ALPN protocol identifier (`PP2_TYPE_ALPN`).
pub const PP2_TYPE_ALPN: u8 = 0x01;
/// HAProxy PROXY v2 TLV type: Authority / SNI hostname (`PP2_TYPE_AUTHORITY`).
pub const PP2_TYPE_AUTHORITY: u8 = 0x02;
/// HAProxy PROXY v2 TLV type: CRC32C checksum (`PP2_TYPE_CRC32C`).
pub const PP2_TYPE_CRC32C: u8 = 0x03;
/// HAProxy PROXY v2 TLV type: No-op padding (`PP2_TYPE_NOOP`).
pub const PP2_TYPE_NOOP: u8 = 0x04;
/// HAProxy PROXY v2 TLV type: Connection unique ID (`PP2_TYPE_UNIQUE_ID`).
pub const PP2_TYPE_UNIQUE_ID: u8 = 0x05;
/// HAProxy PROXY v2 TLV type: Nested SSL/TLS metadata (`PP2_TYPE_SSL`).
pub const PP2_TYPE_SSL: u8 = 0x20;
/// HAProxy PROXY v2 TLV type: Network namespace name (`PP2_TYPE_NETNS`).
pub const PP2_TYPE_NETNS: u8 = 0x30;

/// Errors returned while reading or parsing a HAProxy PROXY-Protocol v2 header.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ProxyProtocolError {
    /// Underlying asynchronous I/O failure.
    #[error("I/O error reading PROXY-Protocol header: {0}")]
    Io(#[from] std::io::Error),

    /// The first 12 bytes did not match [`PROXY_V2_MAGIC`].
    ///
    /// Carries the exact 16-byte preamble on the stack (zero heap allocation)
    /// so callers may inspect or replay it via [`PrefixedStream`].
    #[error("Invalid PROXY-Protocol v2 magic signature: {0:?}")]
    InvalidMagic([u8; 16]),

    /// The protocol version nibble was not `2`.
    #[error("Unsupported PROXY-Protocol version: {0} (expected 2)")]
    UnsupportedVersion(u8),

    /// The command nibble was neither `LOCAL` (`0x0`) nor `PROXY` (`0x1`).
    #[error("Unsupported PROXY-Protocol command: {0} (expected 0=LOCAL or 1=PROXY)")]
    UnsupportedCommand(u8),

    /// The address-family / transport-protocol byte (`header[13]`) was outside the valid
    /// HAProxy PROXY-Protocol v2 combinations (`0x00`, `0x11`, `0x12`, `0x21`, `0x22`, `0x31`, `0x32`).
    #[error("Unsupported PROXY-Protocol address family / transport byte: 0x{0:02x}")]
    UnsupportedAddressFamilyOrTransport(u8),

    /// The declared payload length exceeded [`MAX_PROXY_V2_PAYLOAD_LEN`].
    #[error("PROXY-Protocol payload too large: {0} bytes (max {MAX_PROXY_V2_PAYLOAD_LEN})")]
    PayloadTooLarge(usize),

    /// The address block or a TLV entry was shorter than required by its declared length.
    #[error("Truncated PROXY-Protocol payload: expected at least {expected} bytes, got {got}")]
    TruncatedPayload {
        /// Minimum number of bytes required.
        expected: usize,
        /// Actual number of bytes available.
        got: usize,
    },
}

/// Command nibble decoded from a PROXY-Protocol v2 header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyV2Command {
    /// `LOCAL` (`0x0`): connection originated by the proxy itself (e.g. healthcheck).
    Local,
    /// `PROXY` (`0x1`): connection forwarded on behalf of a client.
    Proxy,
}

/// Transport protocol nibble decoded from a PROXY-Protocol v2 header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyV2Transport {
    /// `UNSPEC` (`0x0`) or unrecognized protocol nibble.
    Unspecified,
    /// `STREAM` (`0x1`, e.g. TCP).
    Stream,
    /// `DGRAM` (`0x2`, e.g. UDP).
    Datagram,
}

/// Source and destination socket addresses carried by a PROXY-Protocol v2 header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProxyV2Addresses {
    /// Original client source address and port.
    pub src: SocketAddr,
    /// Proxy/target destination address and port.
    pub dst: SocketAddr,
}

/// Single Type-Length-Value (TLV) extension parsed from a PROXY-Protocol v2 header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProxyV2Tlv<'a> {
    /// 1-byte TLV type tag (e.g. [`PP2_TYPE_AUTHORITY`], [`PP2_TYPE_ALPN`]).
    pub tlv_type: u8,
    /// Raw TLV value bytes.
    pub value: &'a [u8],
}

/// Zero-copy iterator over the TLV records trailing a [`ProxyV2Header`].
#[derive(Debug, Clone)]
pub struct ProxyV2TlvIter<'a> {
    remaining: &'a [u8],
}

impl<'a> Iterator for ProxyV2TlvIter<'a> {
    type Item = Result<ProxyV2Tlv<'a>, ProxyProtocolError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining.is_empty() {
            return None;
        }
        if self.remaining.len() < 3 {
            let got = self.remaining.len();
            self.remaining = &[];
            return Some(Err(ProxyProtocolError::TruncatedPayload {
                expected: 3,
                got,
            }));
        }
        let tlv_type = self.remaining[0];
        let value_len = u16::from_be_bytes([self.remaining[1], self.remaining[2]]) as usize;
        let total = 3 + value_len;
        if self.remaining.len() < total {
            let got = self.remaining.len();
            self.remaining = &[];
            return Some(Err(ProxyProtocolError::TruncatedPayload {
                expected: total,
                got,
            }));
        }
        let value = &self.remaining[3..total];
        self.remaining = &self.remaining[total..];
        Some(Ok(ProxyV2Tlv { tlv_type, value }))
    }
}

/// Parsed representation of a HAProxy PROXY-Protocol v2 header, including
/// command, transport protocol, source/destination addresses, and raw TLV bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ProxyV2Header {
    /// Decoded command (`LOCAL` or `PROXY`).
    pub command: ProxyV2Command,
    /// Decoded transport protocol (`STREAM`, `DGRAM`, or `UNSPEC`).
    pub transport: ProxyV2Transport,
    /// Decoded source & destination socket addresses (`None` for `LOCAL` or `UNSPEC`/`UNIX`).
    pub addresses: Option<ProxyV2Addresses>,
    /// Raw trailing TLV section bytes (empty when no TLVs were sent).
    pub raw_tlvs: Vec<u8>,
}

impl ProxyV2Header {
    /// Returns the original client source address if present (`PROXY` with IPv4/IPv6).
    pub fn client_addr(&self) -> Option<SocketAddr> {
        self.addresses.map(|a| a.src)
    }

    /// Returns the proxied destination address if present (`PROXY` with IPv4/IPv6).
    pub fn dst_addr(&self) -> Option<SocketAddr> {
        self.addresses.map(|a| a.dst)
    }

    /// Iterates over all TLV extensions in [`Self::raw_tlvs`].
    pub fn tlvs(&self) -> ProxyV2TlvIter<'_> {
        ProxyV2TlvIter {
            remaining: &self.raw_tlvs,
        }
    }

    /// Returns the raw value of the first valid TLV matching `tlv_type`, if present.
    pub fn find_tlv(&self, tlv_type: u8) -> Option<&[u8]> {
        for entry in self.tlvs() {
            match entry {
                Ok(tlv) if tlv.tlv_type == tlv_type => return Some(tlv.value),
                Ok(_) => {}
                Err(_) => return None,
            }
        }
        None
    }

    /// Returns the UTF-8 `PP2_TYPE_AUTHORITY` (SNI/Host) TLV value, if present and valid UTF-8.
    pub fn authority(&self) -> Option<&str> {
        self.find_tlv(PP2_TYPE_AUTHORITY)
            .and_then(|v| std::str::from_utf8(v).ok())
    }

    /// Returns the raw `PP2_TYPE_ALPN` TLV bytes, if present.
    pub fn alpn(&self) -> Option<&[u8]> {
        self.find_tlv(PP2_TYPE_ALPN)
    }
}

/// Encodes a PROXY-Protocol v2 binary `PROXY` header for the given source and
/// destination socket addresses (TCP `STREAM`).
///
/// Returns a 28-byte payload for IPv4 or a 52-byte payload for IPv6 (or mixed IPv4/IPv6).
pub fn encode_proxy_v2(src: SocketAddr, dst: SocketAddr) -> Vec<u8> {
    let mut buf = Vec::with_capacity(52);
    buf.extend_from_slice(&PROXY_V2_MAGIC);

    match (src, dst) {
        (SocketAddr::V4(s), SocketAddr::V4(d)) => {
            buf.push(0x21); // Version 2, Command PROXY
            buf.push(0x11); // AF_INET (IPv4), STREAM (TCP)
            buf.extend_from_slice(&(12u16).to_be_bytes()); // Length: 12 bytes
            buf.extend_from_slice(&s.ip().octets());
            buf.extend_from_slice(&d.ip().octets());
            buf.extend_from_slice(&s.port().to_be_bytes());
            buf.extend_from_slice(&d.port().to_be_bytes());
        }
        (SocketAddr::V6(s), SocketAddr::V6(d)) => {
            buf.push(0x21); // Version 2, Command PROXY
            buf.push(0x21); // AF_INET6 (IPv6), STREAM (TCP)
            buf.extend_from_slice(&(36u16).to_be_bytes()); // Length: 36 bytes
            buf.extend_from_slice(&s.ip().octets());
            buf.extend_from_slice(&d.ip().octets());
            buf.extend_from_slice(&s.port().to_be_bytes());
            buf.extend_from_slice(&d.port().to_be_bytes());
        }
        (s, d) => {
            let s6_ip = match s.ip() {
                IpAddr::V4(v4) => v4.to_ipv6_mapped(),
                IpAddr::V6(v6) => v6,
            };
            let d6_ip = match d.ip() {
                IpAddr::V4(v4) => v4.to_ipv6_mapped(),
                IpAddr::V6(v6) => v6,
            };
            buf.push(0x21); // Version 2, Command PROXY
            buf.push(0x21); // AF_INET6, STREAM
            buf.extend_from_slice(&(36u16).to_be_bytes()); // Length: 36 bytes
            buf.extend_from_slice(&s6_ip.octets());
            buf.extend_from_slice(&d6_ip.octets());
            buf.extend_from_slice(&s.port().to_be_bytes());
            buf.extend_from_slice(&d.port().to_be_bytes());
        }
    }

    buf
}

/// Encodes a fixed 16-byte PROXY-Protocol v2 `LOCAL` header (`AF_UNSPEC`/`UNSPEC`,
/// zero payload length), commonly used by load balancers and relays for health checks.
pub const fn encode_proxy_v2_local() -> [u8; 16] {
    [
        0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A, 0x20, 0x00, 0x00,
        0x00,
    ]
}

fn decode_ipv6_or_mapped(octets: [u8; 16], port: u16) -> SocketAddr {
    let ip = Ipv6Addr::from(octets);
    if let Some(v4) = ip.to_ipv4_mapped() {
        SocketAddr::V4(SocketAddrV4::new(v4, port))
    } else {
        SocketAddr::V6(SocketAddrV6::new(ip, port, 0, 0))
    }
}

fn validate_tlv_framing(raw_tlvs: &[u8]) -> Result<(), ProxyProtocolError> {
    for entry in (ProxyV2TlvIter { remaining: raw_tlvs }) {
        let _ = entry?;
    }
    Ok(())
}

async fn read_proxy_v2_from_fixed_header<R: AsyncRead + Unpin>(
    header: [u8; 16],
    reader: &mut R,
) -> Result<ProxyV2Header, ProxyProtocolError> {
    let version_cmd = header[12];
    let version = version_cmd >> 4;
    if version != 2 {
        return Err(ProxyProtocolError::UnsupportedVersion(version));
    }

    let command = match version_cmd & 0x0F {
        0x0 => ProxyV2Command::Local,
        0x1 => ProxyV2Command::Proxy,
        other => return Err(ProxyProtocolError::UnsupportedCommand(other)),
    };

    let fam_proto = header[13];
    let payload_len = u16::from_be_bytes([header[14], header[15]]) as usize;
    if payload_len > MAX_PROXY_V2_PAYLOAD_LEN {
        return Err(ProxyProtocolError::PayloadTooLarge(payload_len));
    }

    if command == ProxyV2Command::Local {
        // Per HAProxy PROXY v2 §2.2, `LOCAL` ignores the address family/protocol byte
        // and carries optional TLVs in the remaining payload.
        let transport = match fam_proto & 0x0F {
            0x1 => ProxyV2Transport::Stream,
            0x2 => ProxyV2Transport::Datagram,
            _ => ProxyV2Transport::Unspecified,
        };
        let mut payload = vec![0u8; payload_len];
        reader.read_exact(&mut payload).await?;
        validate_tlv_framing(&payload)?;
        return Ok(ProxyV2Header {
            command,
            transport,
            addresses: None,
            raw_tlvs: payload,
        });
    }

    // Per HAProxy PROXY v2 §2.2, only the 7 defined family/transport combinations are valid
    // for `PROXY` headers; all other values MUST be rejected fail-closed by receivers.
    let (fam, transport) = match fam_proto {
        0x00 => (0x0u8, ProxyV2Transport::Unspecified),
        0x11 => (0x1u8, ProxyV2Transport::Stream),
        0x12 => (0x1u8, ProxyV2Transport::Datagram),
        0x21 => (0x2u8, ProxyV2Transport::Stream),
        0x22 => (0x2u8, ProxyV2Transport::Datagram),
        0x31 => (0x3u8, ProxyV2Transport::Stream),
        0x32 => (0x3u8, ProxyV2Transport::Datagram),
        other => return Err(ProxyProtocolError::UnsupportedAddressFamilyOrTransport(other)),
    };

    let mut payload = vec![0u8; payload_len];
    reader.read_exact(&mut payload).await?;

    match fam {
        0x1 => {
            // AF_INET (IPv4): 4B src + 4B dst + 2B sport + 2B dport = 12 bytes
            if payload_len < 12 {
                return Err(ProxyProtocolError::TruncatedPayload {
                    expected: 12,
                    got: payload_len,
                });
            }
            let src_ip = Ipv4Addr::new(payload[0], payload[1], payload[2], payload[3]);
            let dst_ip = Ipv4Addr::new(payload[4], payload[5], payload[6], payload[7]);
            let src_port = u16::from_be_bytes([payload[8], payload[9]]);
            let dst_port = u16::from_be_bytes([payload[10], payload[11]]);
            let raw_tlvs = payload.split_off(12);
            validate_tlv_framing(&raw_tlvs)?;
            Ok(ProxyV2Header {
                command,
                transport,
                addresses: Some(ProxyV2Addresses {
                    src: SocketAddr::V4(SocketAddrV4::new(src_ip, src_port)),
                    dst: SocketAddr::V4(SocketAddrV4::new(dst_ip, dst_port)),
                }),
                raw_tlvs,
            })
        }
        0x2 => {
            // AF_INET6 (IPv6): 16B src + 16B dst + 2B sport + 2B dport = 36 bytes
            if payload_len < 36 {
                return Err(ProxyProtocolError::TruncatedPayload {
                    expected: 36,
                    got: payload_len,
                });
            }
            let mut src_octets = [0u8; 16];
            src_octets.copy_from_slice(&payload[0..16]);
            let mut dst_octets = [0u8; 16];
            dst_octets.copy_from_slice(&payload[16..32]);
            let src_port = u16::from_be_bytes([payload[32], payload[33]]);
            let dst_port = u16::from_be_bytes([payload[34], payload[35]]);
            let raw_tlvs = payload.split_off(36);
            validate_tlv_framing(&raw_tlvs)?;
            Ok(ProxyV2Header {
                command,
                transport,
                addresses: Some(ProxyV2Addresses {
                    src: decode_ipv6_or_mapped(src_octets, src_port),
                    dst: decode_ipv6_or_mapped(dst_octets, dst_port),
                }),
                raw_tlvs,
            })
        }
        0x3 => {
            // AF_UNIX: 108B src + 108B dst = 216 bytes (not representable as SocketAddr)
            if payload_len < 216 {
                return Err(ProxyProtocolError::TruncatedPayload {
                    expected: 216,
                    got: payload_len,
                });
            }
            let raw_tlvs = payload.split_off(216);
            validate_tlv_framing(&raw_tlvs)?;
            Ok(ProxyV2Header {
                command,
                transport,
                addresses: None,
                raw_tlvs,
            })
        }
        _ => {
            validate_tlv_framing(&payload)?;
            Ok(ProxyV2Header {
                command,
                transport,
                addresses: None,
                raw_tlvs: payload,
            })
        }
    }
}

/// Reads and parses a full PROXY-Protocol v2 header (command, transport, source &
/// destination addresses, and trailing TLVs) from an asynchronous reader.
///
/// # Errors
///
/// Returns [`ProxyProtocolError`] if the stream does not begin with [`PROXY_V2_MAGIC`],
/// carries an unsupported version/command, exceeds [`MAX_PROXY_V2_PAYLOAD_LEN`], has a
/// truncated address block, or encounters an I/O error.
pub async fn read_proxy_v2_header<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<ProxyV2Header, ProxyProtocolError> {
    let mut header = [0u8; 16];
    reader.read_exact(&mut header).await?;

    if header[0..12] != PROXY_V2_MAGIC {
        return Err(ProxyProtocolError::InvalidMagic(header));
    }

    read_proxy_v2_from_fixed_header(header, reader).await
}

/// Reads and parses a PROXY-Protocol v2 header from an asynchronous reader,
/// returning only the proxied client source [`SocketAddr`].
///
/// Returns `Ok(Some(client_addr))` if a valid `PROXY` v2 header with IPv4/IPv6
/// addresses is parsed, or `Ok(None)` if the command was `LOCAL` or protocol was `UNSPEC`.
///
/// For destination addresses and TLV extensions, use [`read_proxy_v2_header`].
///
/// # Errors
///
/// Returns [`ProxyProtocolError`] if the header is malformed, has invalid magic, or fails I/O.
pub async fn read_proxy_v2<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Option<SocketAddr>, ProxyProtocolError> {
    let header = read_proxy_v2_header(reader).await?;
    Ok(header.client_addr())
}

/// Accepts an incoming stream that **optionally** begins with a HAProxy PROXY-Protocol v2 header.
///
/// Inspects incoming bytes incrementally against [`PROXY_V2_MAGIC`]:
/// - If the first bytes diverge from `PROXY_V2_MAGIC` (even for payloads shorter than 16 bytes,
///   such as a 6-byte `PING\r\n` or TLS ClientHello fragment), returns `Ok((None, PrefixedStream))`
///   with all already-read bytes buffered cleanly in front of `stream` so downstream readers see
///   the exact original byte stream.
/// - If the stream starts with `PROXY_V2_MAGIC`, parses the full PROXY v2 header fail-closed and
///   returns `Ok((Some(header), PrefixedStream))` with an empty prefix buffer.
///
/// # Security
///
/// Always wrap calls to [`accept_optional_proxy_v2`] (and [`read_proxy_v2_header`])
/// in a bounded timeout (e.g. `tokio::time::timeout(Duration::from_secs(5), ...)`)
/// on internet-facing listeners so slowloris peers that trickle partial magic bytes
/// cannot pin connection tasks indefinitely.
///
/// # Errors
///
/// Returns [`ProxyProtocolError`] if the stream started with [`PROXY_V2_MAGIC`] but the
/// remaining header or payload was malformed, truncated, or too large, or on underlying I/O error.
pub async fn accept_optional_proxy_v2<S: AsyncRead + Unpin>(
    mut stream: S,
) -> Result<(Option<ProxyV2Header>, PrefixedStream<S>), ProxyProtocolError> {
    let mut header = [0u8; 16];
    let mut filled = 0usize;

    while filled < PROXY_V2_MAGIC.len() {
        let n = stream.read(&mut header[filled..PROXY_V2_MAGIC.len()]).await?;
        if n == 0 {
            // Stream closed before 12 bytes without completing a PROXY v2 magic prefix.
            return Ok((None, PrefixedStream::new(header[..filled].to_vec(), stream)));
        }
        filled += n;
        if header[..filled] != PROXY_V2_MAGIC[..filled] {
            return Ok((None, PrefixedStream::new(header[..filled].to_vec(), stream)));
        }
    }

    // All 12 magic bytes matched — commit to PROXY-Protocol v2 and read the remaining 4 header bytes.
    stream.read_exact(&mut header[12..16]).await?;
    let parsed = read_proxy_v2_from_fixed_header(header, &mut stream).await?;
    Ok((Some(parsed), PrefixedStream::new(Vec::new(), stream)))
}

/// A stream wrapper that prepends a buffered byte prefix before reading from the underlying stream.
///
/// Implements both `AsyncRead` and `AsyncWrite` transparently.
#[derive(Debug)]
pub struct PrefixedStream<S> {
    prefix: Cursor<Vec<u8>>,
    stream: S,
}

impl<S> PrefixedStream<S> {
    /// Creates a new [`PrefixedStream`] that yields `prefix` bytes before reading from `stream`.
    pub fn new(prefix: Vec<u8>, stream: S) -> Self {
        Self {
            prefix: Cursor::new(prefix),
            stream,
        }
    }

    /// Returns a shared reference to the underlying stream (e.g. to query `TcpStream::peer_addr`).
    pub fn get_ref(&self) -> &S {
        &self.stream
    }

    /// Returns a mutable reference to the underlying stream (e.g. to configure socket options).
    pub fn get_mut(&mut self) -> &mut S {
        &mut self.stream
    }

    /// Returns the unread slice of the buffered prefix that will be yielded before the
    /// underlying stream is polled.
    pub fn remaining_prefix(&self) -> &[u8] {
        let buf = self.prefix.get_ref();
        let pos = usize::try_from(self.prefix.position()).unwrap_or(buf.len());
        buf.get(pos..).unwrap_or(&[])
    }

    /// Consumes the wrapper and returns the underlying stream (discarding any unread prefix bytes).
    pub fn into_inner(self) -> S {
        self.stream
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let rem = self.remaining_prefix();
        if !rem.is_empty() {
            let to_copy = rem.len().min(buf.remaining());
            buf.put_slice(&rem[..to_copy]);
            let new_pos = self.prefix.position() + (to_copy as u64);
            self.prefix.set_position(new_pos);
            if self.remaining_prefix().is_empty() {
                // Free the prefix heap buffer once completely drained.
                self.prefix = Cursor::new(Vec::new());
            }
            Poll::Ready(Ok(()))
        } else {
            Pin::new(&mut self.stream).poll_read(cx, buf)
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[tokio::test]
    async fn test_encode_and_read_proxy_v2_ipv4() {
        let client_addr: SocketAddr = "198.51.100.42:54321".parse().unwrap();
        let relay_addr: SocketAddr = "203.0.113.1:443".parse().unwrap();

        let encoded = encode_proxy_v2(client_addr, relay_addr);
        assert_eq!(encoded.len(), 28);
        assert_eq!(&encoded[0..12], &PROXY_V2_MAGIC);

        let mut cursor = Cursor::new(encoded.clone());
        let parsed = read_proxy_v2(&mut cursor).await.unwrap();
        assert_eq!(parsed, Some(client_addr));

        let mut cursor2 = Cursor::new(encoded);
        let full = read_proxy_v2_header(&mut cursor2).await.unwrap();
        assert_eq!(full.command, ProxyV2Command::Proxy);
        assert_eq!(full.transport, ProxyV2Transport::Stream);
        assert_eq!(full.client_addr(), Some(client_addr));
        assert_eq!(full.dst_addr(), Some(relay_addr));
        assert!(full.raw_tlvs.is_empty());
    }

    #[tokio::test]
    async fn test_encode_and_read_proxy_v2_ipv6() {
        let client_addr: SocketAddr = "[2001:db8::1234]:49152".parse().unwrap();
        let relay_addr: SocketAddr = "[2001:db8::1]:443".parse().unwrap();

        let encoded = encode_proxy_v2(client_addr, relay_addr);
        assert_eq!(encoded.len(), 52);
        assert_eq!(&encoded[0..12], &PROXY_V2_MAGIC);

        let mut cursor = Cursor::new(encoded.clone());
        let parsed = read_proxy_v2(&mut cursor).await.unwrap();
        assert_eq!(parsed, Some(client_addr));

        let mut cursor2 = Cursor::new(encoded);
        let full = read_proxy_v2_header(&mut cursor2).await.unwrap();
        assert_eq!(full.client_addr(), Some(client_addr));
        assert_eq!(full.dst_addr(), Some(relay_addr));
    }

    #[tokio::test]
    async fn test_encode_and_read_proxy_v2_local() {
        let local_hdr = encode_proxy_v2_local();
        assert_eq!(local_hdr.len(), 16);
        assert_eq!(&local_hdr[0..12], &PROXY_V2_MAGIC);

        let mut cursor = Cursor::new(local_hdr.to_vec());
        let parsed = read_proxy_v2_header(&mut cursor).await.unwrap();
        assert_eq!(parsed.command, ProxyV2Command::Local);
        assert_eq!(parsed.transport, ProxyV2Transport::Unspecified);
        assert_eq!(parsed.addresses, None);
        assert!(parsed.raw_tlvs.is_empty());

        let mut cursor2 = Cursor::new(local_hdr.to_vec());
        assert_eq!(read_proxy_v2(&mut cursor2).await.unwrap(), None);
    }

    #[tokio::test]
    async fn test_read_proxy_v2_header_parses_tlvs() {
        let client_addr: SocketAddr = "198.51.100.42:54321".parse().unwrap();
        let relay_addr: SocketAddr = "203.0.113.1:443".parse().unwrap();

        let mut buf = encode_proxy_v2(client_addr, relay_addr);
        // Append AUTHORITY ("api.example.test") and ALPN ("h2") TLVs
        let authority = b"api.example.test";
        let alpn = b"h2";
        let tlv_bytes_len = (3 + authority.len()) + (3 + alpn.len());
        let new_payload_len = (12 + tlv_bytes_len) as u16;
        buf[14..16].copy_from_slice(&new_payload_len.to_be_bytes());

        buf.push(PP2_TYPE_AUTHORITY);
        buf.extend_from_slice(&(authority.len() as u16).to_be_bytes());
        buf.extend_from_slice(authority);

        buf.push(PP2_TYPE_ALPN);
        buf.extend_from_slice(&(alpn.len() as u16).to_be_bytes());
        buf.extend_from_slice(alpn);

        let mut cursor = Cursor::new(buf);
        let parsed = read_proxy_v2_header(&mut cursor).await.unwrap();
        assert_eq!(parsed.client_addr(), Some(client_addr));
        assert_eq!(parsed.dst_addr(), Some(relay_addr));
        assert_eq!(parsed.authority(), Some("api.example.test"));
        assert_eq!(parsed.alpn(), Some(&b"h2"[..]));

        let tlvs: Vec<_> = parsed.tlvs().collect::<Result<Vec<_>, _>>().unwrap();
        assert_eq!(tlvs.len(), 2);
        assert_eq!(tlvs[0].tlv_type, PP2_TYPE_AUTHORITY);
        assert_eq!(tlvs[1].tlv_type, PP2_TYPE_ALPN);
    }

    #[tokio::test]
    async fn test_read_proxy_v2_invalid_magic() {
        let raw_tls = vec![0x16, 0x03, 0x01, 0x00, 0xA0]; // TLS Handshake Record
        let mut cursor = Cursor::new(raw_tls);
        let err = read_proxy_v2(&mut cursor).await.unwrap_err();
        assert!(matches!(err, ProxyProtocolError::Io(_))); // EOF before 16 bytes

        let fake_bytes = [0x16u8; 16];
        let mut cursor2 = Cursor::new(fake_bytes.to_vec());
        let err2 = read_proxy_v2(&mut cursor2).await.unwrap_err();
        match err2 {
            ProxyProtocolError::InvalidMagic(prefix) => {
                assert_eq!(prefix, fake_bytes);
            }
            other => panic!("Expected InvalidMagic, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn test_read_proxy_v2_rejects_unknown_command() {
        let mut bad = encode_proxy_v2_local();
        bad[12] = 0x22; // Version 2, Command 2 (invalid)
        let mut cursor = Cursor::new(bad.to_vec());
        let err = read_proxy_v2_header(&mut cursor).await.unwrap_err();
        assert!(matches!(err, ProxyProtocolError::UnsupportedCommand(2)));
    }

    #[tokio::test]
    async fn test_accept_optional_proxy_v2_with_and_without_header() {
        // 1. Valid PROXY v2 header followed by payload
        let client_addr: SocketAddr = "198.51.100.42:54321".parse().unwrap();
        let relay_addr: SocketAddr = "203.0.113.1:443".parse().unwrap();
        let mut wire = encode_proxy_v2(client_addr, relay_addr);
        wire.extend_from_slice(b"GET / HTTP/1.1\r\n");

        let (hdr, mut stream) = accept_optional_proxy_v2(Cursor::new(wire)).await.unwrap();
        let hdr = hdr.expect("must parse PROXY v2 header");
        assert_eq!(hdr.client_addr(), Some(client_addr));

        let mut rest = Vec::new();
        stream.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, b"GET / HTTP/1.1\r\n");

        // 2. Non-PROXY stream shorter than 16 bytes (e.g. 6-byte PING) falls back cleanly
        let (hdr_none, mut plain_stream) =
            accept_optional_proxy_v2(Cursor::new(b"PING\r\n".to_vec()))
                .await
                .unwrap();
        assert!(hdr_none.is_none());
        let mut plain_out = Vec::new();
        plain_stream.read_to_end(&mut plain_out).await.unwrap();
        assert_eq!(plain_out, b"PING\r\n");

        // 3. Valid magic followed by malformed version still fails closed
        let mut bad = encode_proxy_v2_local();
        bad[12] = 0x31; // Version 3 (invalid)
        let err = accept_optional_proxy_v2(Cursor::new(bad.to_vec()))
            .await
            .expect_err("must fail closed on bad version after valid magic");
        assert!(matches!(err, ProxyProtocolError::UnsupportedVersion(3)));
    }

    #[tokio::test]
    async fn test_read_proxy_v2_rejects_invalid_family_and_transport() {
        for invalid in [0x01u8, 0x10, 0x13, 0x20, 0x30, 0x41, 0xFF] {
            let mut hdr = encode_proxy_v2_local();
            hdr[12] = 0x21; // Version 2, Command PROXY
            hdr[13] = invalid;
            let mut cursor = Cursor::new(hdr.to_vec());
            let err = read_proxy_v2_header(&mut cursor).await.unwrap_err();
            assert!(
                matches!(
                    err,
                    ProxyProtocolError::UnsupportedAddressFamilyOrTransport(b) if b == invalid
                ),
                "expected UnsupportedAddressFamilyOrTransport(0x{invalid:02x}), got {err:?}"
            );
        }

        // Valid PROXY + UNSPEC (0x00) succeeds with addresses = None
        let mut unspec = encode_proxy_v2_local();
        unspec[12] = 0x21; // PROXY
        unspec[13] = 0x00; // UNSPEC
        let parsed = read_proxy_v2_header(&mut Cursor::new(unspec.to_vec()))
            .await
            .unwrap();
        assert_eq!(parsed.command, ProxyV2Command::Proxy);
        assert_eq!(parsed.transport, ProxyV2Transport::Unspecified);
        assert_eq!(parsed.addresses, None);

        // PROXY + UNSPEC (0x00) with truncated trailing TLV must fail closed
        let mut unspec_bad_tlv = unspec.to_vec();
        unspec_bad_tlv[14..16].copy_from_slice(&(2u16).to_be_bytes());
        unspec_bad_tlv.extend_from_slice(&[PP2_TYPE_ALPN, 0x00]); // < 3-byte TLV header
        let err = read_proxy_v2_header(&mut Cursor::new(unspec_bad_tlv))
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            ProxyProtocolError::TruncatedPayload { expected: 3, got: 2 }
        ));
    }

    #[tokio::test]
    async fn test_prefixed_stream_reads_prefix_then_body() {
        let prefix = b"HELLO ".to_vec();
        let body = Cursor::new(b"WORLD".to_vec());
        let mut stream = PrefixedStream::new(prefix, body);

        assert_eq!(stream.remaining_prefix(), b"HELLO ");
        assert_eq!(stream.get_ref().get_ref().as_slice(), b"WORLD");
        assert!(format!("{stream:?}").contains("PrefixedStream"));

        let mut first = [0u8; 3];
        stream.read_exact(&mut first).await.unwrap();
        assert_eq!(&first, b"HEL");
        assert_eq!(stream.remaining_prefix(), b"LO ");

        let mut rest = Vec::new();
        stream.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, b"LO WORLD");
        assert!(stream.remaining_prefix().is_empty());
        assert_eq!(stream.prefix.get_ref().capacity(), 0);
        assert_eq!(stream.get_mut().position(), 5);
    }

    #[tokio::test]
    async fn test_read_proxy_v2_header_rejects_truncated_tlv_block() {
        let client_addr: SocketAddr = "198.51.100.42:54321".parse().unwrap();
        let relay_addr: SocketAddr = "203.0.113.1:443".parse().unwrap();

        // Valid AUTHORITY TLV followed by a truncated ALPN TLV claiming 10 bytes with only 2 present
        let mut buf = encode_proxy_v2(client_addr, relay_addr);
        let authority = b"api.example.test";
        let tlv_bytes_len = (3 + authority.len()) + 5; // 5 bytes instead of 3 + 10
        buf[14..16].copy_from_slice(&((12 + tlv_bytes_len) as u16).to_be_bytes());
        buf.push(PP2_TYPE_AUTHORITY);
        buf.extend_from_slice(&(authority.len() as u16).to_be_bytes());
        buf.extend_from_slice(authority);
        buf.push(PP2_TYPE_ALPN);
        buf.extend_from_slice(&(10u16).to_be_bytes());
        buf.extend_from_slice(b"h2");

        let err = read_proxy_v2_header(&mut Cursor::new(buf))
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            ProxyProtocolError::TruncatedPayload { expected: 13, got: 5 }
        ));
    }
}
