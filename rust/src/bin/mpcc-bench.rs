//! Dependency-free MPCC codec micro-benchmark.
//!
//! Usage: `mpcc-bench [--quick]`. Prints one JSON object per line:
//! `{"suite":"rust-codec","name":..,"payload_bytes":..,"ns_per_op":..,"mib_per_s":..}`.
//! Each figure is the median of several timed batches after a warm-up batch.
//! Build with `--release`; debug numbers are meaningless.
use mpcc_core::{decode, encode, Frame, HEADER_SIZE};
use std::hint::black_box;
use std::time::Instant;

fn median(mut values: Vec<f64>) -> f64 {
    values.sort_by(|a, b| a.total_cmp(b));
    values[values.len() / 2]
}

/// Median nanoseconds per call of `op` over `repeats` batches of `iterations`.
fn measure(iterations: u64, repeats: usize, mut op: impl FnMut()) -> f64 {
    for _ in 0..iterations.min(1000) {
        op();
    }
    let samples = (0..repeats)
        .map(|_| {
            let start = Instant::now();
            for _ in 0..iterations {
                op();
            }
            start.elapsed().as_nanos() as f64 / iterations as f64
        })
        .collect();
    median(samples)
}

fn report(name: &str, payload: usize, ns: f64) {
    let bytes = (HEADER_SIZE + payload) as f64;
    let mib_per_s = bytes / ns * 1e9 / (1024.0 * 1024.0);
    println!(
        "{{\"suite\":\"rust-codec\",\"name\":\"{name}\",\"payload_bytes\":{payload},\
         \"ns_per_op\":{ns:.1},\"mib_per_s\":{mib_per_s:.1}}}"
    );
}

fn main() {
    let quick = std::env::args().any(|a| a == "--quick");
    let repeats = if quick { 3 } else { 9 };
    for payload in [0usize, 64, 1024, 65536] {
        // Keep total bytes per batch roughly constant across payload sizes.
        let iterations = (if quick { 2_000_000 } else { 50_000_000 } / (HEADER_SIZE + payload) as u64).max(20);
        let frame = Frame { kind: 1, stream_id: 7, sequence: 42, payload: vec![0xA5; payload] };
        let wire = encode(&frame).expect("valid frame");
        let ns = measure(iterations, repeats, || {
            black_box(encode(black_box(&frame)).expect("valid frame"));
        });
        report("encode", payload, ns);
        let ns = measure(iterations, repeats, || {
            black_box(decode(black_box(&wire)).expect("valid wire"));
        });
        report("decode", payload, ns);
    }
}
