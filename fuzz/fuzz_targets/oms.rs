//! OpenSSF Model Signing bundles and their statements.
#![no_main]
use heimdall::oms::{Bundle, Statement};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|text: &str| {
    if let Ok(bundle) = Bundle::parse(text) {
        let _ = Statement::parse(&bundle.payload);
    }
    let _ = Statement::parse(text.as_bytes());
});
