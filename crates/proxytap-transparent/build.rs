fn main() {
    #[cfg(target_os = "macos")]
    {
        println!("cargo:rerun-if-changed=objc/TransparentBridge.h");
        println!("cargo:rerun-if-changed=objc/TransparentBridge.m");
        cc::Build::new()
            .include("objc")
            .file("objc/TransparentBridge.m")
            .flag("-fobjc-arc")
            .flag("-Wall")
            .flag("-Wextra")
            .compile("proxytap_transparent_bridge");

        println!("cargo:rustc-link-lib=framework=Foundation");
        println!("cargo:rustc-link-lib=framework=AppKit");
        println!("cargo:rustc-link-lib=framework=SystemExtensions");
        println!("cargo:rustc-link-lib=framework=NetworkExtension");
    }
}
