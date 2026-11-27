#![no_main]
libfuzzer_sys::fuzz_target!(|data: &[u8]| mpcc_fuzz::check_sensor_stream(data));
