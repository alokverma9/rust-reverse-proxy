#![no_main]

use ferrogate::routing::normalize_path;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(raw) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(norm) = normalize_path(raw) {
        assert!(norm.starts_with('/'));
        assert!(!norm.contains("//"));
        assert!(!norm.split('/').any(|seg| seg == ".."));
        assert!(!norm.chars().any(char::is_control));
        assert_eq!(normalize_path(&norm), Ok(norm));
    }
});
