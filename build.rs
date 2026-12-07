//! Ensure every binary advertising an embedded UI includes its entry point.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var_os("CARGO_FEATURE_FRONTEND").is_none() {
        return;
    }
    println!("cargo:rerun-if-changed=frontend/dist");
    if !std::path::Path::new("frontend/dist/index.html").is_file() {
        panic!("The frontend feature needs the web bundle. Run `npm --prefix frontend ci` and `npm --prefix frontend run build` before building the binary.");
    }
}
