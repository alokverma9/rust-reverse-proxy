#![no_main]

use std::path::Path;

use ferrogate::config::load::load_str;
use ferrogate::config::redact::render_redacted_toml;
use ferrogate::config::validate::{ValidationMode, validate};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(raw) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(loaded) = load_str(Path::new("fuzz.toml"), raw) {
        let _report = validate(&loaded.config, ValidationMode::Check);
        let _rendered = render_redacted_toml(&loaded.config);
    }
});
