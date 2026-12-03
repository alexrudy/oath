//! Traces reach a collector, labelled with the build which sent them.

use std::io::{Read, Write};
use std::net::TcpListener;

use oath_tracing::{OpenTelemetryConfig, Service, TracingConfig};

#[test]
fn exports_spans_with_build_metadata() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = format!("http://{}/v1/traces", listener.local_addr().unwrap());

    // A collector which accepts one request.
    let collector = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut request = Vec::new();
        let mut buffer = [0; 4096];
        loop {
            let read = stream.read(&mut buffer).unwrap();
            request.extend_from_slice(&buffer[..read]);
            let text = String::from_utf8_lossy(&request);
            // The span name comes after the resource, so the metadata is here too.
            if read == 0 || text.contains("exported-span") {
                break;
            }
        }
        stream
            .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
            .unwrap();
        String::from_utf8_lossy(&request).into_owned()
    });

    let config = TracingConfig {
        opentelemetry: Some(OpenTelemetryConfig {
            endpoint: Some(endpoint),
            ..Default::default()
        }),
        ..Default::default()
    };
    let guard = config
        .init(Service {
            name: "test-service",
            version: "9.8.7",
            revision: "abc1234",
        })
        .unwrap();
    tracing::info_span!("exported-span").in_scope(|| {});
    drop(guard);

    let request = collector.join().unwrap();
    for expected in [
        "POST /v1/traces",
        "service.name",
        "test-service",
        "service.version",
        "9.8.7",
        "vcs.ref.head.revision",
        "abc1234",
        "exported-span",
    ] {
        assert!(request.contains(expected), "missing {expected}");
    }
}
