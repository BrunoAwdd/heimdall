//! The list of `heim approve`: one spelling as well.
#![no_main]
use heimdall::approved::Approved;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|text: &str| {
    if let Ok(list) = Approved::parse(text) {
        assert_eq!(list.to_text(), text);
    }
});
