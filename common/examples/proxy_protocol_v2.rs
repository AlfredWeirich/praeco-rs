//! HAProxy PROXY-Protocol v2 encoding (`PROXY` & `LOCAL`), full header + TLV
//! parsing, and transparent `PrefixedStream` fallback for mixed traffic.
//!
//! Run with:
//! `cargo run -p praeco-common --no-default-features --features "proxy-protocol" --example proxy_protocol_v2`

use std::io::Cursor;
use std::net::SocketAddr;

use praeco_common::proxy_protocol::{
    PP2_TYPE_ALPN, PP2_TYPE_AUTHORITY, accept_optional_proxy_v2, encode_proxy_v2,
    encode_proxy_v2_local, read_proxy_v2_header,
};
use tokio::io::AsyncReadExt;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let client_addr: SocketAddr = "198.51.100.42:54321".parse()?;
    let proxy_addr: SocketAddr = "203.0.113.1:443".parse()?;

    // 1. Encode a PROXY v2 header and attach AUTHORITY (SNI) + ALPN TLVs
    let mut wire = encode_proxy_v2(client_addr, proxy_addr);
    let authority = b"api.example.test";
    let alpn = b"h2";
    let tlv_len = (3 + authority.len()) + (3 + alpn.len());
    wire[14..16].copy_from_slice(&((12 + tlv_len) as u16).to_be_bytes());
    wire.push(PP2_TYPE_AUTHORITY);
    wire.extend_from_slice(&(authority.len() as u16).to_be_bytes());
    wire.extend_from_slice(authority);
    wire.push(PP2_TYPE_ALPN);
    wire.extend_from_slice(&(alpn.len() as u16).to_be_bytes());
    wire.extend_from_slice(alpn);
    wire.extend_from_slice(b"GET /health HTTP/1.1\r\n");

    let (header, mut stream) = accept_optional_proxy_v2(Cursor::new(wire)).await?;
    if let Some(hdr) = header {
        println!(
            "PROXY v2: cmd={:?} src={:?} dst={:?} authority={:?} alpn={:?}",
            hdr.command,
            hdr.client_addr(),
            hdr.dst_addr(),
            hdr.authority(),
            hdr.alpn().and_then(|b| std::str::from_utf8(b).ok()),
        );
    }
    let mut payload = String::new();
    stream.read_to_string(&mut payload).await?;
    println!("Trailing application payload: {payload:?}");

    // 2. Encode & parse a 16-byte LOCAL healthcheck header
    let local_bytes = encode_proxy_v2_local();
    let local_hdr = read_proxy_v2_header(&mut Cursor::new(local_bytes.to_vec())).await?;
    println!("LOCAL header command={:?} addresses={:?}", local_hdr.command, local_hdr.addresses);

    // 3. Plain non-PROXY traffic (even < 16 bytes) falls back cleanly via PrefixedStream
    let (none_hdr, mut plain_stream) =
        accept_optional_proxy_v2(Cursor::new(b"PING\r\n".to_vec())).await?;
    let mut plain_body = String::new();
    plain_stream.read_to_string(&mut plain_body).await?;
    println!("Plain traffic: proxy_header={none_hdr:?} payload={plain_body:?}");

    Ok(())
}
