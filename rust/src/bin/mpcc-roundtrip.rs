//! Canonicalize a single hex-encoded MPCC frame, for Python/Rust differential CI.
//! Usage: mpcc-roundtrip HEX_FRAME ; stdout canonical hex, errors exit nonzero.
//!        mpcc-roundtrip --stdin ; one hex frame per line, prints "ok HEX" or "err" per line.
use mpcc_core::{decode, encode};
use std::fmt::Write;

fn hex_to_bytes(hex: &str) -> Result<Vec<u8>, &'static str> {
    if !hex.len().is_multiple_of(2) { return Err("odd hex length"); }
    let mut out = Vec::with_capacity(hex.len() / 2);
    for pair in hex.as_bytes().as_chunks::<2>().0 {
        let s = std::str::from_utf8(pair).map_err(|_| "invalid utf8")?;
        out.push(u8::from_str_radix(s, 16).map_err(|_| "invalid hex")?);
    }
    Ok(out)
}

fn canonical(arg: &str) -> Result<String, String> {
    let bytes = hex_to_bytes(arg).map_err(str::to_owned)?;
    let frame = decode(&bytes).map_err(|e| format!("{e:?}"))?;
    let canonical = encode(&frame).map_err(|e| format!("{e:?}"))?;
    let mut output = String::with_capacity(canonical.len() * 2);
    for byte in canonical { write!(&mut output, "{byte:02x}").unwrap(); }
    Ok(output)
}

fn run() -> Result<String, String> {
    let arg = std::env::args().nth(1).ok_or("expected hex frame")?;
    canonical(&arg)
}

fn main() {
    if std::env::args().nth(1).as_deref() == Some("--stdin") {
        use std::io::{BufRead, Write as _};
        let stdout = std::io::stdout();
        let mut out = std::io::BufWriter::new(stdout.lock());
        for line in std::io::stdin().lock().lines() {
            let line = line.expect("stdin");
            match canonical(line.trim()) {
                Ok(hex) => writeln!(out, "ok {hex}"),
                Err(_) => writeln!(out, "err"),
            }.expect("stdout");
        }
        return;
    }
    match run() {
        Ok(s) => println!("{s}"),
        Err(e) => {
            eprintln!("MPCC frame rejected: {e}");
            std::process::exit(2);
        }
    }
}
