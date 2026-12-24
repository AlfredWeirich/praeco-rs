//! Pure synchronous JSON <-> Protobuf gRPC transcoding and status mapping example
//! (requires zero Tokio / zero Tonic dependencies).
//!
//! Run with:
//! `cargo run -p praeco-grpc-json --no-default-features --example json_protobuf_codec`

use http::{HeaderMap, HeaderValue};
use praeco_grpc_json::{
    DescriptorPool, decode_grpc_frame_to_json_by_name, encode_json_to_grpc_frame_by_name,
    extract_grpc_status, map_grpc_status_to_http, parse_grpc_path,
};
use prost_reflect::prost_types::{
    DescriptorProto, FieldDescriptorProto, FileDescriptorProto, FileDescriptorSet,
    MethodDescriptorProto, ServiceDescriptorProto,
    field_descriptor_proto::{Label, Type},
};

fn build_demo_pool() -> Result<DescriptorPool, Box<dyn std::error::Error>> {
    let file = FileDescriptorProto {
        name: Some("greeter.proto".into()),
        package: Some("demo".into()),
        syntax: Some("proto3".into()),
        message_type: vec![DescriptorProto {
            name: Some("HelloMessage".into()),
            field: vec![FieldDescriptorProto {
                name: Some("greeting".into()),
                json_name: Some("greeting".into()),
                number: Some(1),
                label: Some(Label::Optional as i32),
                r#type: Some(Type::String as i32),
                ..Default::default()
            }],
            ..Default::default()
        }],
        service: vec![ServiceDescriptorProto {
            name: Some("Greeter".into()),
            method: vec![MethodDescriptorProto {
                name: Some("SayHello".into()),
                input_type: Some(".demo.HelloMessage".into()),
                output_type: Some(".demo.HelloMessage".into()),
                ..Default::default()
            }],
            ..Default::default()
        }],
        ..Default::default()
    };
    Ok(DescriptorPool::from_file_descriptor_set(FileDescriptorSet {
        file: vec![file],
    })?)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let pool = build_demo_pool()?;
    let (service, method) = parse_grpc_path("/api/v1/demo.Greeter/SayHello")?;

    let json_in = br#"{"greeting":"Hello from JSON!"}"#;
    let frame = encode_json_to_grpc_frame_by_name(&pool, service, method, json_in)?;
    println!(
        "Encoded gRPC frame for /{service}/{method}: {} bytes (compressed_flag={})",
        frame.len(),
        frame[0]
    );

    let json_out = decode_grpc_frame_to_json_by_name(&pool, service, method, &frame)?;
    println!("Decoded JSON response: {}", String::from_utf8_lossy(&json_out));

    let mut trailers = HeaderMap::new();
    trailers.insert("grpc-status", HeaderValue::from_static("7"));
    trailers.insert(
        "grpc-message",
        HeaderValue::from_static("tenant%20not%20authorized"),
    );
    if let Some((code, msg)) = extract_grpc_status(&trailers) {
        println!(
            "gRPC status {code} -> HTTP {} ({:?})",
            map_grpc_status_to_http(code),
            msg
        );
    }
    Ok(())
}
