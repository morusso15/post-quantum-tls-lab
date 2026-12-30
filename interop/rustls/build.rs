use std::env;
use std::fs;
use std::path::Path;

fn main() {
    let manifest_dir = env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR");
    let lock_path = Path::new(&manifest_dir).join("Cargo.lock");
    let lock = fs::read_to_string(&lock_path).expect("Cargo.lock is required");
    println!("cargo:rerun-if-changed=Cargo.lock");

    let mut found: Vec<(String, String)> = Vec::new();
    for block in lock.split("[[package]]").skip(1) {
        let mut name = String::new();
        let mut version = String::new();
        for line in block.lines() {
            let line = line.trim();
            if let Some(rest) = line.strip_prefix("name = \"") {
                name = rest.trim_end_matches('"').to_string();
            } else if let Some(rest) = line.strip_prefix("version = \"") {
                version = rest.trim_end_matches('"').to_string();
            }
        }
        if matches!(name.as_str(), "rustls" | "aws-lc-rs" | "rustls-pemfile") {
            found.push((name, version));
        }
    }

    for (name, version) in &found {
        match name.as_str() {
            "rustls" => println!("cargo:rustc-env=PIN_RUSTLS_VERSION={}", version),
            "aws-lc-rs" => println!("cargo:rustc-env=PIN_AWS_LC_RS_VERSION={}", version),
            "rustls-pemfile" => {
                println!("cargo:rustc-env=PIN_RUSTLS_PEMFILE_VERSION={}", version)
            }
            _ => {}
        }
    }
    for required in ["rustls", "aws-lc-rs", "rustls-pemfile"] {
        assert!(
            found.iter().any(|(name, _)| name == required),
            "Cargo.lock is missing pinned package {}",
            required
        );
    }
}
