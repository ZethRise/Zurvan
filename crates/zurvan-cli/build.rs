use std::process::Command;

fn main() {
    println!("cargo:rerun-if-env-changed=ZURVAN_BUILD_NUMBER");
    println!("cargo:rerun-if-changed=../../.git/HEAD");
    println!("cargo:rerun-if-changed=../../.git/refs/heads");

    let build = std::env::var("ZURVAN_BUILD_NUMBER")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .or_else(|| {
            Command::new("git")
                .args(["rev-list", "--count", "HEAD"])
                .output()
                .ok()
                .filter(|o| o.status.success())
                .and_then(|o| String::from_utf8(o.stdout).ok())
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| "0".to_owned());

    println!("cargo:rustc-env=ZURVAN_BUILD_NUMBER={build}");
}
