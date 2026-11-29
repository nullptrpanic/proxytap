fn main() {
    #[cfg(target_os = "macos")]
    {
        println!("cargo:rerun-if-changed=src/macos_proc.c");
        cc::Build::new()
            .file("src/macos_proc.c")
            .flag("-Wall")
            .flag("-Wextra")
            .compile("proxytap_macos_proc");
    }
}
