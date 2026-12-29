#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| curl_fuzz::scenarios::websocket(data));
