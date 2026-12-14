// Preserve all existing build-time policy checks and generated artifacts.
mod checks {
    include!("build.rs");
    pub fn run() {
        main();
    }
}

fn main() {
    checks::run();
    println!("cargo:rerun-if-changed=build_elf.rs");
    println!("cargo:rerun-if-changed=version_scripts/fromfp.map");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("linux") {
        let target_arch = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
        let encoded_rustflags = std::env::var("CARGO_ENCODED_RUSTFLAGS").unwrap_or_default();
        let fuzzing_build = encoded_rustflags
            .split('\x1f')
            .any(|flag| flag == "--cfg=fuzzing" || flag == "fuzzing")
            || encoded_rustflags.contains("--cfg fuzzing");
        let release = std::env::var_os("CARGO_CFG_DEBUG_ASSERTIONS").is_none();
        let owned_unwind_release =
            release && std::env::var_os("CARGO_FEATURE_OWNED_UNWIND_STUB").is_some();
        let standalone_with_libc_map = !fuzzing_build
            && std::env::var_os("CARGO_FEATURE_STANDALONE").is_some()
            && owned_unwind_release;
        if target_arch == "x86_64" {
            if !standalone_with_libc_map {
                let manifest =
                    std::env::var("CARGO_MANIFEST_DIR").expect("Cargo manifest directory");
                let base_map_path = format!("{manifest}/version_scripts/fromfp.map");
                let version_map_path = if owned_unwind_release {
                    let out_dir = std::env::var("OUT_DIR").expect("OUT_DIR");
                    let base_map = std::fs::read_to_string(&base_map_path)
                        .expect("read version_scripts/fromfp.map");
                    let owned_map = format!(
                        "{base_map}\n\
/* Explicit .symver directives in owned_unwind_abi.rs own these assignments. */\n\
GCC_3.0 {{}};\n\
GCC_3.3 {{}} GCC_3.0;\n\
GCC_4.2.0 {{}} GCC_3.3;\n\
GCC_4.3.0 {{}} GCC_4.2.0;\n"
                    );
                    let combined_path = format!("{out_dir}/owned_unwind_fromfp.map");
                    std::fs::write(&combined_path, owned_map)
                        .expect("write owned_unwind_fromfp.map");
                    combined_path
                } else {
                    base_map_path
                };
                // Only define version nodes. Unlike libc.map this does not assign
                // guessed glibc versions to unrelated interposition exports, and has
                // no missing _Unwind_* requirements. LLD (the Rust target default)
                // combines these nodes with rustc's anonymous visibility script.
                println!("cargo:rustc-cdylib-link-arg=-Wl,--version-script={version_map_path}");
            }
            // The `.symver name,alias,remove` directives in fromfp_abi drop the
            // `__frankenlibc_c23_*` export names, but rustc's own anonymous
            // version script still lists them and rustc links with
            // --no-undefined-version, so every release link failed ("version
            // script assignment of 'global' to symbol '__frankenlibc_c23_fromfp'
            // failed: symbol not defined"). The later flag wins in LLD.
            println!("cargo:rustc-cdylib-link-arg=-Wl,--undefined-version");
        } else if target_arch == "aarch64" && release {
            if !standalone_with_libc_map {
                let out_dir = std::env::var("OUT_DIR").expect("OUT_DIR");
                // termios_abi binds both generations even without owned unwind.
                let mut map = String::from("GLIBC_2.17 {};\nGLIBC_2.42 {};\n");
                if owned_unwind_release {
                    map.push_str(
                        "\
/* Explicit .symver directives in owned_unwind_abi.rs own these assignments. */\n\
GCC_3.0 {};\n\
GCC_3.3 {} GCC_3.0;\n\
GCC_4.2.0 {} GCC_3.3;\n\
GCC_4.3.0 {} GCC_4.2.0;\n\
GCC_4.5.0 {} GCC_4.3.0;\n",
                    );
                }
                let map_path = format!("{out_dir}/interpose_aarch64.map");
                std::fs::write(&map_path, map).expect("write interpose_aarch64.map");
                println!("cargo:rustc-cdylib-link-arg=-Wl,--version-script={map_path}");
            }
            if owned_unwind_release {
                println!("cargo:rustc-cdylib-link-arg=-Wl,--undefined-version");
            }
        }
    }
}
