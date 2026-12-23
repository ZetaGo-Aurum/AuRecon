// Compiles the C layer and links the few system libraries it needs.
fn main() {
    let sources = ["iface.c", "neigh.c", "ping.c", "syn.c", "trace.c", "wifi.c"];
    let mut build = cc::Build::new();
    build.include("csrc").std("c11").warnings(false);
    for file in sources {
        build.file(format!("csrc/{file}"));
        println!("cargo:rerun-if-changed=csrc/{file}");
    }
    println!("cargo:rerun-if-changed=csrc/aunet.h");
    println!("cargo:rerun-if-changed=csrc/util.h");

    let os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if os == "windows" {
        build.define("_WIN32_WINNT", "0x0601");
        build.define("WIN32_LEAN_AND_MEAN", None);
    } else {
        // Hardening for code that reads kernel and network buffers.
        build.flag_if_supported("-fstack-protector-strong");
    }
    build.compile("aunet");
    if os == "windows" {
        println!("cargo:rustc-link-lib=iphlpapi");
        println!("cargo:rustc-link-lib=ws2_32");
    }
}
