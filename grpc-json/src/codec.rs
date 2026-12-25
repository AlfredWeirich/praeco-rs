//! Zero-codegen JSON ↔ Protobuf gRPC Length-Prefixed-Message transcoding codec.

use bytes::{BufMut, Bytes, BytesMut};
use prost::Message;
use prost_reflect::{DescriptorPool, DynamicMessage, MethodDescriptor};
use serde::de::DeserializeSeed;

/// Typed domain error returned by JSON ↔ Protobuf gRPC transcoding operations.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum TranscodeError {
    /// URI path did not contain a valid `/<Service>/<Method>` suffix.
    #[error("Invalid gRPC path '{path}': expected /<Fully.Qualified.Service>/<Method>")]
    InvalidPath {
        /// Raw URI path provided by the caller.
        path: String,
    },

    /// Requested gRPC service was not found in the [`DescriptorPool`].
    #[error("gRPC service '{service}' not found")]
    ServiceNotFound {
        /// Fully qualified service name.
        service: String,
    },

    /// Requested gRPC method was not found on the resolved service.
    #[error("gRPC method '{method}' not found on service '{service}'")]
    MethodNotFound {
        /// Fully qualified service name.
        service: String,
        /// Method name.
        method: String,
    },

    /// Incoming JSON payload did not match the target Protobuf input message schema.
    #[error("Invalid JSON payload: {0}")]
    InvalidJson(String),

    /// Encoded Protobuf payload exceeded the 4-byte gRPC frame length limit (`u32::MAX`).
    #[error("Encoded Protobuf message exceeds 4 GiB gRPC frame length limit ({len} bytes)")]
    FrameTooLarge {
        /// Encoded Protobuf byte length.
        len: usize,
    },

    /// Failed to encode a `DynamicMessage` into Protobuf wire bytes.
    #[error("Failed to encode Protobuf message: {0}")]
    ProtobufEncode(#[from] prost::EncodeError),

    /// Incoming gRPC response frame was shorter than the 5-byte LPM header.
    #[error("Invalid gRPC frame: buffer shorter than 5-byte header ({len} bytes)")]
    FrameTooShort {
        /// Actual byte length received.
        len: usize,
    },

    /// Incoming gRPC response frame carried a non-zero compression flag.
    #[error("Unsupported compressed gRPC frame (flag={flag})")]
    UnsupportedCompression {
        /// Compression byte in the 5-byte gRPC header.
        flag: u8,
    },

    /// Declared gRPC frame length exceeded available bytes (or overflowed `usize`).
    #[error("Truncated gRPC frame: declared {declared} payload bytes, available {available}")]
    TruncatedFrame {
        /// Payload length declared in the 4-byte big-endian header.
        declared: u32,
        /// Available bytes after the 5-byte header.
        available: usize,
    },

    /// Failed to decode the Protobuf response payload against the output message descriptor.
    #[error("Failed to decode Protobuf message: {0}")]
    ProtobufDecode(#[from] prost::DecodeError),

    /// Failed to serialize the decoded `DynamicMessage` back into JSON.
    #[error("Failed to serialize Protobuf response to JSON: {0}")]
    JsonSerialize(#[from] serde_json::Error),
}

/// Parses a gRPC request URI path (`/<prefix...>/<Fully.Qualified.Service>/<Method>`)
/// into `(&str service, &str method)` taking the final two non-empty segments.
///
/// # Errors
///
/// Returns [`TranscodeError::InvalidPath`] if fewer than two non-empty path segments exist.
pub fn parse_grpc_path(path: &str) -> Result<(&str, &str), TranscodeError> {
    let trimmed = path.trim_matches('/');
    let mut parts = trimmed.rsplit('/');
    let (Some(method), Some(service)) = (parts.next(), parts.next()) else {
        return Err(TranscodeError::InvalidPath {
            path: path.to_string(),
        });
    };
    if service.is_empty() || method.is_empty() {
        return Err(TranscodeError::InvalidPath {
            path: path.to_string(),
        });
    }
    Ok((service, method))
}

/// Resolves a [`MethodDescriptor`] from `pool` by fully-qualified `service` name and
/// `method` name.
///
/// # Errors
///
/// Returns [`TranscodeError::ServiceNotFound`] or [`TranscodeError::MethodNotFound`].
pub fn resolve_method(
    pool: &DescriptorPool,
    service: &str,
    method: &str,
) -> Result<MethodDescriptor, TranscodeError> {
    let svc = pool
        .get_service_by_name(service)
        .ok_or_else(|| TranscodeError::ServiceNotFound {
            service: service.to_string(),
        })?;
    svc.methods()
        .find(|m| m.name() == method)
        .ok_or_else(|| TranscodeError::MethodNotFound {
            service: service.to_string(),
            method: method.to_string(),
        })
}

/// Deserializes `json_bytes` against `method.input()`, encodes the resulting Protobuf
/// message, and wraps it in a 5-byte uncompressed gRPC Length-Prefixed-Message frame
/// (`[0x00][u32 BE length][protobuf bytes]`).
///
/// # Errors
///
/// Returns [`TranscodeError::InvalidJson`], [`TranscodeError::FrameTooLarge`], or
/// [`TranscodeError::ProtobufEncode`].
pub fn encode_json_to_grpc_frame(
    method: &MethodDescriptor,
    json_bytes: &[u8],
) -> Result<Bytes, TranscodeError> {
    let mut deserializer = serde_json::Deserializer::from_slice(json_bytes);
    let dynamic_msg = method
        .input()
        .deserialize(&mut deserializer)
        .map_err(|e| TranscodeError::InvalidJson(e.to_string()))?;
    deserializer
        .end()
        .map_err(|e| TranscodeError::InvalidJson(e.to_string()))?;

    let encoded_len = dynamic_msg.encoded_len();
    let payload_len_u32 = u32::try_from(encoded_len)
        .map_err(|_| TranscodeError::FrameTooLarge { len: encoded_len })?;

    let mut frame = BytesMut::with_capacity(5 + encoded_len);
    frame.put_u8(0);
    frame.put_u32(payload_len_u32);
    dynamic_msg.encode(&mut frame)?;
    Ok(frame.freeze())
}

/// Convenience helper combining [`resolve_method`] and [`encode_json_to_grpc_frame`].
///
/// # Errors
///
/// Returns any resolution or encoding [`TranscodeError`].
pub fn encode_json_to_grpc_frame_by_name(
    pool: &DescriptorPool,
    service: &str,
    method: &str,
    json_bytes: &[u8],
) -> Result<Bytes, TranscodeError> {
    let desc = resolve_method(pool, service, method)?;
    encode_json_to_grpc_frame(&desc, json_bytes)
}

/// Validates a 5-byte gRPC Length-Prefixed-Message header (`[compressed: u8][len: u32 BE]`)
/// and returns the uncompressed Protobuf payload slice without panicking on truncated
/// or overflowing headers.
///
/// # Errors
///
/// Returns [`TranscodeError::FrameTooShort`], [`TranscodeError::UnsupportedCompression`],
/// or [`TranscodeError::TruncatedFrame`].
pub fn extract_grpc_frame(buf: &[u8]) -> Result<&[u8], TranscodeError> {
    if buf.len() < 5 {
        return Err(TranscodeError::FrameTooShort { len: buf.len() });
    }
    if buf[0] != 0 {
        return Err(TranscodeError::UnsupportedCompression { flag: buf[0] });
    }
    let declared = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]);
    let payload_len = declared as usize;
    let available = buf.len() - 5;
    let end = 5usize
        .checked_add(payload_len)
        .filter(|&end| end <= buf.len())
        .ok_or(TranscodeError::TruncatedFrame {
            declared,
            available,
        })?;
    Ok(&buf[5..end])
}

/// Validates a binary gRPC response frame, decodes its Protobuf payload using
/// `method.output()`, and serializes the message into JSON bytes.
///
/// # Errors
///
/// Returns frame validation, [`TranscodeError::ProtobufDecode`], or
/// [`TranscodeError::JsonSerialize`].
pub fn decode_grpc_frame_to_json(
    method: &MethodDescriptor,
    frame_bytes: &[u8],
) -> Result<Vec<u8>, TranscodeError> {
    let raw_protobuf = extract_grpc_frame(frame_bytes)?;
    let mut dynamic_msg = DynamicMessage::new(method.output());
    dynamic_msg.merge(raw_protobuf)?;
    Ok(serde_json::to_vec(&dynamic_msg)?)
}

/// Convenience helper combining [`resolve_method`] and [`decode_grpc_frame_to_json`].
///
/// # Errors
///
/// Returns any resolution, frame validation, or decoding [`TranscodeError`].
pub fn decode_grpc_frame_to_json_by_name(
    pool: &DescriptorPool,
    service: &str,
    method: &str,
    frame_bytes: &[u8],
) -> Result<Vec<u8>, TranscodeError> {
    let desc = resolve_method(pool, service, method)?;
    decode_grpc_frame_to_json(&desc, frame_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use prost_reflect::prost_types::{
        DescriptorProto, FieldDescriptorProto, FileDescriptorProto, FileDescriptorSet,
        MethodDescriptorProto, ServiceDescriptorProto,
        field_descriptor_proto::{Label, Type},
    };

    fn sample_pool() -> DescriptorPool {
        let file = FileDescriptorProto {
            name: Some("echo.proto".into()),
            package: Some("demo".into()),
            syntax: Some("proto3".into()),
            message_type: vec![DescriptorProto {
                name: Some("EchoMsg".into()),
                field: vec![FieldDescriptorProto {
                    name: Some("text".into()),
                    json_name: Some("text".into()),
                    number: Some(1),
                    label: Some(Label::Optional as i32),
                    r#type: Some(Type::String as i32),
                    ..Default::default()
                }],
                ..Default::default()
            }],
            service: vec![ServiceDescriptorProto {
                name: Some("EchoService".into()),
                method: vec![MethodDescriptorProto {
                    name: Some("Say".into()),
                    input_type: Some(".demo.EchoMsg".into()),
                    output_type: Some(".demo.EchoMsg".into()),
                    ..Default::default()
                }],
                ..Default::default()
            }],
            ..Default::default()
        };
        DescriptorPool::from_file_descriptor_set(FileDescriptorSet { file: vec![file] }).unwrap()
    }

    #[test]
    fn test_roundtrip_json_to_grpc_frame_and_back() {
        let pool = sample_pool();
        let (svc, method) = parse_grpc_path("/api/v1/demo.EchoService/Say").unwrap();
        assert_eq!((svc, method), ("demo.EchoService", "Say"));

        let frame =
            encode_json_to_grpc_frame_by_name(&pool, svc, method, br#"{"text":"hello"}"#).unwrap();
        assert_eq!(frame[0], 0);
        let len = u32::from_be_bytes([frame[1], frame[2], frame[3], frame[4]]) as usize;
        assert_eq!(frame.len(), 5 + len);

        let json = decode_grpc_frame_to_json_by_name(&pool, svc, method, &frame).unwrap();
        let val: serde_json::Value = serde_json::from_slice(&json).unwrap();
        assert_eq!(val["text"], "hello");

        // Trailing garbage / smuggled extra JSON objects must fail closed.
        assert!(matches!(
            encode_json_to_grpc_frame_by_name(&pool, svc, method, br#"{"text":"hi"} trailing"#),
            Err(TranscodeError::InvalidJson(_))
        ));
        assert!(matches!(
            encode_json_to_grpc_frame_by_name(&pool, svc, method, br#"{"text":"a"}{"text":"b"}"#),
            Err(TranscodeError::InvalidJson(_))
        ));
    }

    #[test]
    fn test_extract_grpc_frame_rejects_malformed_and_compressed() {
        assert!(matches!(
            extract_grpc_frame(&[0, 0, 0, 1]),
            Err(TranscodeError::FrameTooShort { len: 4 })
        ));
        assert!(matches!(
            extract_grpc_frame(&[1, 0, 0, 0, 1, 0xAA]),
            Err(TranscodeError::UnsupportedCompression { flag: 1 })
        ));
        assert!(matches!(
            extract_grpc_frame(&[0, 0, 0, 0, 10, 1, 2]),
            Err(TranscodeError::TruncatedFrame {
                declared: 10,
                available: 2
            })
        ));
        assert!(matches!(
            extract_grpc_frame(&[0, 0xFF, 0xFF, 0xFF, 0xFF, 1]),
            Err(TranscodeError::TruncatedFrame {
                declared: u32::MAX,
                available: 1
            })
        ));
    }

    #[test]
    fn test_parse_grpc_path_and_missing_symbols() {
        let pool = sample_pool();
        assert!(matches!(
            parse_grpc_path("/onlyone"),
            Err(TranscodeError::InvalidPath { .. })
        ));
        assert!(matches!(
            resolve_method(&pool, "missing.Svc", "Call"),
            Err(TranscodeError::ServiceNotFound { .. })
        ));
        assert!(matches!(
            resolve_method(&pool, "demo.EchoService", "Missing"),
            Err(TranscodeError::MethodNotFound { .. })
        ));
    }
}
