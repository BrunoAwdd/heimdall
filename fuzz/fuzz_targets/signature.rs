//! A `.sig` file: what parses has one spelling, and that is the input.
#![no_main]
use heimdall::signature::SigFile;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|text: &str| {
    if let Ok(sig) = SigFile::parse(text) {
        assert_eq!(sig.to_text(), text);
    }
});
