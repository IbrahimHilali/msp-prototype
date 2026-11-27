//! Replays the committed fuzz corpora and regression inputs on stable Rust,
//! so every input a fuzzer ever kept (and every crash it found) stays covered
//! by `cargo test` without nightly or cargo-fuzz.
use std::{fs, path::Path};

fn replay(target: &str, check: fn(&[u8])) {
    let mut count = 0;
    for dir in ["corpus", "regressions"] {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(dir).join(target);
        let Ok(entries) = fs::read_dir(&path) else { continue };
        for entry in entries {
            let file = entry.unwrap().path();
            let data = fs::read(&file).unwrap();
            let result = std::panic::catch_unwind(|| check(&data));
            assert!(result.is_ok(), "{target}: input {} violates an invariant", file.display());
            count += 1;
        }
    }
    assert!(count > 0, "{target}: no corpus inputs found");
}

#[test] fn frame() { replay("frame", mpcc_fuzz::check_frame) }
#[test] fn envelope() { replay("envelope", mpcc_fuzz::check_envelope) }
#[test] fn observation() { replay("observation", mpcc_fuzz::check_observation) }
#[test] fn sensor_stream() { replay("sensor_stream", mpcc_fuzz::check_sensor_stream) }
#[test] fn ledger_ops() { replay("ledger_ops", mpcc_fuzz::check_ledger_ops) }
#[test] fn ledger_file() { replay("ledger_file", mpcc_fuzz::check_ledger_file) }
#[test] fn power_loss() { replay("power_loss", mpcc_fuzz::check_power_loss) }
