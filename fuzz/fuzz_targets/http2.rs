#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| curl_fuzz::scenarios::http2(data));
