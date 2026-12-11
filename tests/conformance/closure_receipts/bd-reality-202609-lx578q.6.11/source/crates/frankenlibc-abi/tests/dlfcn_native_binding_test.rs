#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use std::ffi::{CString, c_int, c_void};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use frankenlibc_abi::dlfcn_abi::{dlclose, dlopen, dlsym, native_dso_handle_for_tests};
#[path = "common/dlsym_oracle.rs"]
mod dlsym_oracle;

#[derive(Clone, Copy)]
enum Loader {
    Host,
    Native,
}
impl Loader {
    fn open(self, path: &Path, flags: c_int) -> *mut c_void {
        let path = CString::new(path.as_os_str().as_bytes()).unwrap();
        let handle = unsafe {
            match self {
                Self::Native => dlopen(path.as_ptr(), flags),
                Self::Host => {
                    let open: unsafe extern "C" fn(*const libc::c_char, c_int) -> *mut c_void =
                        dlsym_oracle::host_fn(c"dlopen", dlopen as *const ());
                    open(path.as_ptr(), flags)
                }
            }
        };
        assert!(!handle.is_null(), "binding fixture must load");
        if matches!(self, Self::Native) {
            assert!(
                native_dso_handle_for_tests(handle),
                "host fallback is not native binding"
            );
        }
        handle
    }
    fn close(self, handle: *mut c_void) {
        let result = unsafe {
            match self {
                Self::Native => dlclose(handle),
                Self::Host => {
                    let close: unsafe extern "C" fn(*mut c_void) -> c_int =
                        dlsym_oracle::host_fn(c"dlclose", dlclose as *const ());
                    close(handle)
                }
            }
        };
        assert_eq!(result, 0);
    }
    fn symbol(self, handle: *mut c_void, name: &str) -> *mut c_void {
        let name = CString::new(name).unwrap();
        let pointer = unsafe {
            match self {
                Self::Native => dlsym(handle, name.as_ptr()),
                Self::Host => {
                    let symbol: unsafe extern "C" fn(
                        *mut c_void,
                        *const libc::c_char,
                    ) -> *mut c_void = dlsym_oracle::host_fn(c"dlsym", dlsym as *const ());
                    symbol(handle, name.as_ptr())
                }
            }
        };
        assert!(!pointer.is_null(), "missing {name:?}");
        pointer
    }
    fn value(self, handle: *mut c_void, name: &str, x: c_int) -> c_int {
        // SAFETY: fixture call sites declare this exact C function signature.
        let call: unsafe extern "C" fn(c_int) -> c_int =
            unsafe { std::mem::transmute(self.symbol(handle, name)) };
        unsafe { call(x) }
    }
    fn data(self, handle: *mut c_void, name: &str) -> c_int {
        // SAFETY: fixture variables are live, aligned C integers.
        unsafe { *self.symbol(handle, name).cast::<c_int>() }
    }
}

struct Fixture {
    dir: PathBuf,
}
impl Fixture {
    fn new() -> Self {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("fl_binding_{}_{stamp}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        Self { dir }
    }
    fn compile(&self, name: &str, source: &str, dependencies: &[&Path]) -> PathBuf {
        let input = self.dir.join(format!("{name}.c"));
        let output = self.dir.join(format!("{name}.so"));
        std::fs::write(&input, source).unwrap();
        let result = Command::new("cc")
            .args(["-shared", "-fPIC", "-nostdlib", "-Wl,--build-id=none"])
            .arg(&input)
            .arg("-Wl,--no-as-needed")
            .args(dependencies)
            .arg("-o")
            .arg(&output)
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "cc failed: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        output
    }
}

fn child_case(name: &str) -> bool {
    if std::env::var("FL_BINDING_CHILD").as_deref() == Ok(name) {
        return true;
    }
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", name, "--nocapture"])
        .env("FL_BINDING_CHILD", name)
        .env_remove("LD_DYNAMIC_WEAK")
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(25);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            assert!(status.success(), "binding child failed: {status}");
            return false;
        }
        if Instant::now() >= deadline {
            child.kill().unwrap();
            let _ = child.wait();
            panic!("binding child deadlocked: {name}");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

const GLOBAL: &str = "int binding_data=40; int binding_op(int x){return binding_data+x;}";
const LOCAL: &str = "int binding_data=7; int binding_op(int x){return binding_data+x;} int answer(int x){return binding_op(x)+binding_data;}";

#[test]
fn native_binding_preempts_own_data_and_function_definitions() {
    if !child_case("native_binding_preempts_own_data_and_function_definitions") {
        return;
    }
    for loader in [Loader::Host, Loader::Native] {
        let f = Fixture::new();
        let global = f.compile("global", GLOBAL, &[]);
        let local = f.compile("local", LOCAL, &[]);
        let p = loader.open(&global, libc::RTLD_NOW | libc::RTLD_GLOBAL);
        let h = loader.open(&local, libc::RTLD_NOW);
        assert_eq!(
            loader.value(h, "answer", 1),
            81,
            "default-visible definitions must be preempted"
        );
        assert_eq!(
            loader.data(h, "binding_data"),
            7,
            "dlsym(handle) must not use relocation scope"
        );
        // An open with new flags must not silently rebind resident relocations.
        let again = loader.open(&local, libc::RTLD_NOW | libc::RTLD_DEEPBIND);
        assert_eq!(again, h);
        assert_eq!(loader.value(h, "answer", 1), 81);
        loader.close(again);
        loader.close(p);
        assert_eq!(loader.value(h, "answer", 1), 81);
        if matches!(loader, Loader::Native) {
            assert!(native_dso_handle_for_tests(p));
        }
        loader.close(h);
        if matches!(loader, Loader::Native) {
            assert!(!native_dso_handle_for_tests(p));
        }
        let h = loader.open(&local, libc::RTLD_NOW);
        assert_eq!(loader.value(h, "answer", 1), 15);
        loader.close(h);
    }
}

#[test]
fn native_binding_deepbind_uses_root_and_dependency_scope() {
    if !child_case("native_binding_deepbind_uses_root_and_dependency_scope") {
        return;
    }
    for loader in [Loader::Host, Loader::Native] {
        for deep in [false, true] {
            let f = Fixture::new();
            let global = f.compile("global", GLOBAL, &[]);
            let dep = f.compile(
                "dependency",
                "int binding_data=8; int binding_op(int x){return binding_data+x;}",
                &[],
            );
            let root=f.compile("root","extern int binding_data; extern int binding_op(int); int answer(int x){return binding_op(x)+binding_data;}",&[&dep]);
            let p = loader.open(&global, libc::RTLD_NOW | libc::RTLD_GLOBAL);
            let h = loader.open(
                &root,
                libc::RTLD_NOW | if deep { libc::RTLD_DEEPBIND } else { 0 },
            );
            assert_eq!(loader.value(h, "answer", 1), if deep { 17 } else { 81 });
            assert_eq!(loader.data(h, "binding_data"), 8);
            loader.close(h);
            loader.close(p);
        }
    }
}

fn u16_at(bytes: &[u8], offset: usize) -> usize {
    u16::from_le_bytes(bytes[offset..offset + 2].try_into().unwrap()) as usize
}
fn u64_at(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap())
}

fn add_symbolic_tag(path: &Path, tag: i64) {
    let mut bytes = std::fs::read(path).unwrap();
    let start = u64_at(&bytes, 32) as usize;
    let stride = u16_at(&bytes, 54);
    let count = u16_at(&bytes, 56);
    let mut changed = false;
    for i in 0..count {
        let header = start + i * stride;
        if u32::from_le_bytes(bytes[header..header + 4].try_into().unwrap()) != 2 {
            continue;
        }
        let offset = u64_at(&bytes, header + 8) as usize;
        let size = u64_at(&bytes, header + 32) as usize;
        for entry in (offset..offset + size).step_by(16) {
            if u64_at(&bytes, entry) == 0 {
                assert!(entry + 32 <= offset + size);
                assert_eq!(u64_at(&bytes, entry + 16), 0);
                bytes[entry..entry + 8].copy_from_slice(&tag.to_le_bytes());
                bytes[entry + 8..entry + 16]
                    .copy_from_slice(&(if tag == 30 { 2u64 } else { 0u64 }).to_le_bytes());
                changed = true;
                break;
            }
        }
    }
    assert!(changed);
    std::fs::write(path, bytes).unwrap();
}

#[test]
fn native_binding_honors_dynamic_symbolic_metadata() {
    if !child_case("native_binding_honors_dynamic_symbolic_metadata") {
        return;
    }
    for loader in [Loader::Host, Loader::Native] {
        for tag in [16, 30] {
            let f = Fixture::new();
            let global = f.compile("global", GLOBAL, &[]);
            let local = f.compile("local", LOCAL, &[]);
            // Patching only runtime metadata preserves all preemptible dynamic
            // relocations. A -Bsymbolic-only fixture can be vacuous because the
            // static linker may have resolved those references already.
            add_symbolic_tag(&local, tag);
            let p = loader.open(&global, libc::RTLD_NOW | libc::RTLD_GLOBAL);
            let h = loader.open(&local, libc::RTLD_NOW);
            assert_eq!(loader.value(h, "answer", 1), 15);
            loader.close(h);
            loader.close(p);
        }
    }
}

#[test]
fn native_binding_protected_definitions_remain_local() {
    if !child_case("native_binding_protected_definitions_remain_local") {
        return;
    }
    for loader in [Loader::Host, Loader::Native] {
        let f = Fixture::new();
        let global = f.compile("global", GLOBAL, &[]);
        let local = f.compile(
            "local",
            r#"
            __attribute__((visibility("protected"))) int binding_data=7;
            __attribute__((visibility("protected"))) int binding_op(int x){return binding_data+x;}
            int *data_slot=&binding_data; int(*function_slot)(int)=binding_op;
            int answer(int x){return function_slot(x)+*data_slot;}
        "#,
            &[],
        );
        let p = loader.open(&global, libc::RTLD_NOW | libc::RTLD_GLOBAL);
        let h = loader.open(&local, libc::RTLD_NOW);
        assert_eq!(loader.value(h, "answer", 1), 15);
        assert_eq!(loader.data(h, "binding_data"), 7);
        loader.close(h);
        loader.close(p);
    }
}

#[test]
fn native_binding_regular_function_can_preempt_ifunc() {
    if !child_case("native_binding_regular_function_can_preempt_ifunc") {
        return;
    }
    for loader in [Loader::Host, Loader::Native] {
        for deep in [false, true] {
            let f = Fixture::new();
            let global = f.compile("global", "int binding_dispatch(int x){return 90+x;}", &[]);
            let local = f.compile(
                "local",
                r#"
                static int calls; static int implementation(int x){return 20+x;}
                static void *choose(void){++calls;return implementation;}
                int binding_dispatch(int) __attribute__((ifunc("choose")));
                int answer(int x){return binding_dispatch(x);} int count(int x){return calls;}
            "#,
                &[],
            );
            let p = loader.open(&global, libc::RTLD_NOW | libc::RTLD_GLOBAL);
            let h = loader.open(
                &local,
                libc::RTLD_NOW | if deep { libc::RTLD_DEEPBIND } else { 0 },
            );
            assert_eq!(loader.value(h, "answer", 1), if deep { 21 } else { 91 });
            assert_eq!(loader.value(h, "count", 0), if deep { 1 } else { 0 });
            assert_eq!(
                loader.value(h, "binding_dispatch", 1),
                21,
                "explicit lookup selects the owning IFUNC"
            );
            assert_eq!(loader.value(h, "count", 0), if deep { 2 } else { 1 });
            loader.close(h);
            loader.close(p);
        }
    }
}

#[test]
fn native_binding_ifunc_can_preempt_regular_function() {
    if !child_case("native_binding_ifunc_can_preempt_regular_function") {
        return;
    }
    for loader in [Loader::Host, Loader::Native] {
        for deep in [false, true] {
            let f = Fixture::new();
            let global=f.compile("global",r#"
                static int implementation(int x){return 90+x;} static void *choose(void){return implementation;}
                int binding_dispatch(int) __attribute__((ifunc("choose")));
            "#,&[]);
            let local=f.compile("local","int binding_dispatch(int x){return 20+x;} int answer(int x){return binding_dispatch(x);}",&[]);
            let p = loader.open(&global, libc::RTLD_NOW | libc::RTLD_GLOBAL);
            let h = loader.open(
                &local,
                libc::RTLD_NOW | if deep { libc::RTLD_DEEPBIND } else { 0 },
            );
            assert_eq!(loader.value(h, "answer", 1), if deep { 21 } else { 91 });
            assert_eq!(loader.value(h, "binding_dispatch", 1), 21);
            loader.close(h);
            loader.close(p);
        }
    }
}

#[test]
fn native_binding_tls_uses_the_same_deepbind_scope() {
    if !child_case("native_binding_tls_uses_the_same_deepbind_scope") {
        return;
    }
    for loader in [Loader::Host, Loader::Native] {
        for deep in [false, true] {
            let f = Fixture::new();
            let global = f.compile("global", "__thread int binding_tls=90;", &[]);
            let local = f.compile(
                "local",
                "__thread int binding_tls=20; int answer(int x){return binding_tls+x;}",
                &[],
            );
            let p = loader.open(&global, libc::RTLD_NOW | libc::RTLD_GLOBAL);
            let h = loader.open(
                &local,
                libc::RTLD_NOW | if deep { libc::RTLD_DEEPBIND } else { 0 },
            );
            assert_eq!(loader.value(h, "answer", 1), if deep { 21 } else { 91 });
            assert_eq!(loader.data(h, "binding_tls"), 20);
            let raw = h as usize;
            std::thread::spawn(move || {
                assert_eq!(
                    loader.value(raw as *mut c_void, "answer", 1),
                    if deep { 21 } else { 91 }
                );
                assert_eq!(loader.data(raw as *mut c_void, "binding_tls"), 20);
            })
            .join()
            .unwrap();
            loader.close(h);
            loader.close(p);
        }
    }
}

#[test]
fn native_binding_weak_references_and_first_provider_match_host() {
    if !child_case("native_binding_weak_references_and_first_provider_match_host") {
        return;
    }
    for loader in [Loader::Host, Loader::Native] {
        let f = Fixture::new();
        let weak = f.compile(
            "weak",
            "__attribute__((weak)) int binding_choice(int x){return 10+x;}",
            &[],
        );
        let strong = f.compile("strong", "int binding_choice(int x){return 20+x;}", &[]);
        let root=f.compile("root",r#"
            extern int absent_optional(int) __attribute__((weak));
            extern int absent_data __attribute__((weak));
            extern int binding_choice(int);
            int answer(int x){if(absent_optional || &absent_data)return -1;return binding_choice(x);}
        "#,&[]);
        let w = loader.open(&weak, libc::RTLD_NOW | libc::RTLD_GLOBAL);
        let s = loader.open(&strong, libc::RTLD_NOW | libc::RTLD_GLOBAL);
        let h = loader.open(&root, libc::RTLD_NOW);
        assert_eq!(loader.value(h, "answer", 1), 11);
        loader.close(h);
        loader.close(s);
        loader.close(w);
    }
}

#[test]
fn native_loader_accepts_lld_packed_version_tables() {
    if !child_case("native_loader_accepts_lld_packed_version_tables") {
        return;
    }
    // Skip gracefully on hosts where lld is not installed; unit tests in
    // dlfcn_versions.rs exercise packed aux pools unconditionally.
    if Command::new("ld.lld").arg("--version").output().is_err() {
        return;
    }
    for loader in [Loader::Host, Loader::Native] {
        let f = Fixture::new();
        let map_a = f.dir.join("a.map");
        let map_b = f.dir.join("b.map");
        std::fs::write(&map_a, "VA_1 { global: fn_a; local: *; };\n").unwrap();
        std::fs::write(&map_b, "VB_1 { global: fn_b; local: *; };\n").unwrap();
        let src_a = f.dir.join("a.c");
        let src_b = f.dir.join("b.c");
        let src_c = f.dir.join("c.c");
        let lib_a = f.dir.join("libva.so");
        let lib_b = f.dir.join("libvb.so");
        let lib_c = f.dir.join("consumer.so");
        std::fs::write(&src_a, "int fn_a(int x) { return x + 10; }\n").unwrap();
        std::fs::write(&src_b, "int fn_b(int x) { return x + 20; }\n").unwrap();
        std::fs::write(
            &src_c,
            "extern int fn_a(int); extern int fn_b(int); int combined(int x) { return fn_a(x) + fn_b(x); }\n",
        )
        .unwrap();

        for (src, map, soname, out) in [
            (&src_a, &map_a, "libva.so", &lib_a),
            (&src_b, &map_b, "libvb.so", &lib_b),
        ] {
            let status = Command::new("cc")
                .args([
                    "-fuse-ld=lld",
                    "-shared",
                    "-fPIC",
                    "-nostdlib",
                    "-Wl,--build-id=none",
                ])
                .arg(src)
                .arg(format!(
                    "-Wl,-soname,{soname},--version-script={}",
                    map.display()
                ))
                .arg("-o")
                .arg(out)
                .output()
                .unwrap();
            assert!(
                status.status.success(),
                "lld provider link failed: {}",
                String::from_utf8_lossy(&status.stderr)
            );
        }
        let status = Command::new("cc")
            .args([
                "-fuse-ld=lld",
                "-shared",
                "-fPIC",
                "-nostdlib",
                "-Wl,--build-id=none",
                "-Wl,--no-as-needed",
            ])
            .arg(format!("-Wl,-rpath,{}", f.dir.display()))
            .arg(&src_c)
            .arg(&lib_a)
            .arg(&lib_b)
            .arg("-o")
            .arg(&lib_c)
            .output()
            .unwrap();
        assert!(
            status.status.success(),
            "lld consumer link failed: {}",
            String::from_utf8_lossy(&status.stderr)
        );

        let h = loader.open(&lib_c, libc::RTLD_NOW);
        assert_eq!(loader.value(h, "combined", 5), 40);
        loader.close(h);
    }
}

#[test]
fn native_loader_accepts_default_symver_dso() {
    if !child_case("native_loader_accepts_default_symver_dso") {
        return;
    }
    for loader in [Loader::Host, Loader::Native] {
        let f = Fixture::new();
        let src_prov = f.dir.join("dsym_prov.c");
        let src_cons = f.dir.join("dsym_cons.c");
        let lib_prov = f.dir.join("libdsym.so.1");
        let lib_cons = f.dir.join("dsym_cons.so");
        std::fs::write(&src_prov, "int dsym_add(int x) { return x + 31; }\n").unwrap();
        std::fs::write(
            &src_cons,
            "extern int dsym_add(int); int answer(int x) { return dsym_add(x) + 1; }\n",
        )
        .unwrap();

        let status = Command::new("cc")
            .args([
                "-shared",
                "-fPIC",
                "-nostdlib",
                "-Wl,--build-id=none",
                "-Wl,-soname,libdsym.so.1",
                "-Wl,--default-symver",
            ])
            .arg(&src_prov)
            .arg("-o")
            .arg(&lib_prov)
            .output()
            .unwrap();
        assert!(
            status.status.success(),
            "default-symver provider link failed: {}",
            String::from_utf8_lossy(&status.stderr)
        );
        let status = Command::new("cc")
            .args([
                "-shared",
                "-fPIC",
                "-nostdlib",
                "-Wl,--build-id=none",
                "-Wl,--no-as-needed",
            ])
            .arg(format!("-Wl,-rpath,{}", f.dir.display()))
            .arg(&src_cons)
            .arg(&lib_prov)
            .arg("-o")
            .arg(&lib_cons)
            .output()
            .unwrap();
        assert!(
            status.status.success(),
            "default-symver consumer link failed: {}",
            String::from_utf8_lossy(&status.stderr)
        );

        let h = loader.open(&lib_cons, libc::RTLD_NOW);
        assert_eq!(loader.value(h, "answer", 10), 42);
        loader.close(h);
    }
}

#[cfg(target_arch = "x86_64")]
#[test]
fn native_loader_copy_relocation_captures_ifunc_resolved_pointer() {
    if !child_case("native_loader_copy_relocation_captures_ifunc_resolved_pointer") {
        return;
    }
    // Run on `Loader::Native`: host glibc's `ELF_RTYPE_CLASS_COPY` only skips
    // `lt_executable` (never a `dlopen`-loaded object with `DF_1_PIE` cleared),
    // matching `dlfcn_native_memory_test`'s native-only `R_X86_64_COPY` fixture.
    let f = Fixture::new();
    let src_prov = f.dir.join("copy_ifunc_prov.c");
    let src_cons = f.dir.join("copy_ifunc_cons.c");
    let lib_prov = f.dir.join("libcopyifunc.so");
    let cons_pie = f.dir.join("cons_copy_ifunc.so");
    std::fs::write(
        &src_prov,
        r#"
static int real_add(int x) { return x + 77; }
static void *resolve_add(void) { return (void *)real_add; }
int ifunc_add(int x) __attribute__((ifunc("resolve_add")));
struct Ops { int (*fn)(int); int tag; };
struct Ops shared_ops = { ifunc_add, 42 };
"#,
    )
    .unwrap();
    std::fs::write(
        &src_cons,
        r#"
struct Ops { int (*fn)(int); int tag; };
extern struct Ops shared_ops;
int answer(int x) { return shared_ops.fn(x) + shared_ops.tag; }
int _start(void) { return 0; }
"#,
    )
    .unwrap();

    let prov_out = Command::new("cc")
        .args([
            "-shared",
            "-fPIC",
            "-nostdlib",
            "-Wl,--build-id=none",
            "-Wl,-soname,libcopyifunc.so",
        ])
        .arg(&src_prov)
        .arg("-o")
        .arg(&lib_prov)
        .output()
        .unwrap();
    assert!(
        prov_out.status.success(),
        "copy_ifunc provider failed: {}",
        String::from_utf8_lossy(&prov_out.stderr)
    );
    let cons_out = Command::new("cc")
        .args([
            "-fPIE",
            "-pie",
            "-nostdlib",
            "-Wl,--build-id=none",
            "-Wl,--export-dynamic",
            "-Wl,--no-as-needed",
        ])
        .arg(format!("-Wl,-rpath,{}", f.dir.display()))
        .arg(&src_cons)
        .arg("-L")
        .arg(&f.dir)
        .arg("-lcopyifunc")
        .arg("-o")
        .arg(&cons_pie)
        .output()
        .unwrap();
    assert!(
        cons_out.status.success(),
        "copy_ifunc consumer failed: {}",
        String::from_utf8_lossy(&cons_out.stderr)
    );

    let reloc_out = Command::new("readelf")
        .args(["-r"])
        .arg(&cons_pie)
        .output()
        .unwrap();
    let reloc_text = String::from_utf8_lossy(&reloc_out.stdout);
    assert!(
        reloc_text.contains("R_X86_64_COPY") && reloc_text.contains("shared_ops"),
        "expected linker-emitted R_X86_64_COPY for shared_ops:\n{reloc_text}"
    );

    // Clear DF_1_PIE so dlopen accepts this ET_DYN COPY fixture.
    let mut elf_bytes = std::fs::read(&cons_pie).unwrap();
    let phoff = u64::from_le_bytes(elf_bytes[32..40].try_into().unwrap()) as usize;
    let phentsize = u16::from_le_bytes(elf_bytes[54..56].try_into().unwrap()) as usize;
    let phnum = u16::from_le_bytes(elf_bytes[56..58].try_into().unwrap()) as usize;
    for i in 0..phnum {
        let off = phoff + i * phentsize;
        let p_type = u32::from_le_bytes(elf_bytes[off..off + 4].try_into().unwrap());
        if p_type == 2 {
            let d_off =
                u64::from_le_bytes(elf_bytes[off + 8..off + 16].try_into().unwrap()) as usize;
            let d_sz =
                u64::from_le_bytes(elf_bytes[off + 32..off + 40].try_into().unwrap()) as usize;
            for pos in (d_off..d_off + d_sz).step_by(16) {
                let tag = u64::from_le_bytes(elf_bytes[pos..pos + 8].try_into().unwrap());
                if tag == 0x6fff_fffb {
                    let val = u64::from_le_bytes(elf_bytes[pos + 8..pos + 16].try_into().unwrap());
                    let cleared = val & !0x0800_0000;
                    elf_bytes[pos + 8..pos + 16].copy_from_slice(&cleared.to_le_bytes());
                }
            }
        }
    }
    std::fs::write(&cons_pie, elf_bytes).unwrap();

    let h = Loader::Native.open(&cons_pie, libc::RTLD_NOW);
    assert_eq!(Loader::Native.value(h, "answer", 5), 124);
    Loader::Native.close(h);
}

#[cfg(target_arch = "x86_64")]
#[test]
fn native_loader_libmvec_sse2_wrappers_match_scalar() {
    if !child_case("native_loader_libmvec_sse2_wrappers_match_scalar") {
        return;
    }
    let f = Fixture::new();
    let src = f.dir.join("mvec_probe.c");
    let dso = f.dir.join("libmvec_probe.so");
    std::fs::write(
        &src,
        r#"
#include <emmintrin.h>
extern __m128d _ZGVbN2v_cos(__m128d);
extern __m128d _ZGVbN2v_log2(__m128d);
extern __m128  _ZGVbN4v_sinf(__m128);
extern __m128  _ZGVbN4v_expf(__m128);
extern __m128d _ZGVbN2vv_pow(__m128d, __m128d);
extern void _ZGVbN2vvv_sincos(__m128d, __m128i, __m128i);
extern double cos(double);
extern double log2(double);
extern float sinf(float);
extern float expf(float);
extern double pow(double, double);
extern double sin(double);

int answer(int x) {
    (void)x;
    double d_in[2] = {0.25, 1.5};
    double d_out[2] = {0.0, 0.0};
    _mm_storeu_pd(d_out, _ZGVbN2v_cos(_mm_loadu_pd(d_in)));
    if (d_out[0] != cos(d_in[0]) || d_out[1] != cos(d_in[1])) return 1;

    double l_in[2] = {2.0, 8.0};
    _mm_storeu_pd(d_out, _ZGVbN2v_log2(_mm_loadu_pd(l_in)));
    if (d_out[0] != log2(l_in[0]) || d_out[1] != log2(l_in[1])) return 2;

    float f_in[4] = {0.0f, 0.5f, 1.0f, -0.75f};
    float f_out[4] = {0.0f, 0.0f, 0.0f, 0.0f};
    _mm_storeu_ps(f_out, _ZGVbN4v_sinf(_mm_loadu_ps(f_in)));
    for (int i = 0; i < 4; i++) {
        if (f_out[i] != sinf(f_in[i])) return 10 + i;
    }

    _mm_storeu_ps(f_out, _ZGVbN4v_expf(_mm_loadu_ps(f_in)));
    for (int i = 0; i < 4; i++) {
        if (f_out[i] != expf(f_in[i])) return 20 + i;
    }

    double b_in[2] = {2.0, 3.0};
    double e_in[2] = {3.0, 2.0};
    _mm_storeu_pd(d_out, _ZGVbN2vv_pow(_mm_loadu_pd(b_in), _mm_loadu_pd(e_in)));
    if (d_out[0] != pow(2.0, 3.0) || d_out[1] != pow(3.0, 2.0)) return 30;

    double s_out[2] = {0.0, 0.0};
    double c_out[2] = {0.0, 0.0};
    long long sp[2] = {(long long)&s_out[0], (long long)&s_out[1]};
    long long cp[2] = {(long long)&c_out[0], (long long)&c_out[1]};
    _ZGVbN2vvv_sincos(
        _mm_loadu_pd(d_in),
        _mm_loadu_si128((const __m128i *)sp),
        _mm_loadu_si128((const __m128i *)cp)
    );
    if (s_out[0] != sin(d_in[0]) || s_out[1] != sin(d_in[1])) return 40;
    if (c_out[0] != cos(d_in[0]) || c_out[1] != cos(d_in[1])) return 41;
    return 0;
}
"#,
    )
    .unwrap();

    let status = Command::new("cc")
        .args(["-shared", "-fPIC", "-nostdlib", "-Wl,--build-id=none"])
        .arg(&src)
        .arg("-o")
        .arg(&dso)
        .output()
        .unwrap();
    assert!(
        status.status.success(),
        "libmvec probe compile failed: {}",
        String::from_utf8_lossy(&status.stderr)
    );

    let h = Loader::Native.open(&dso, libc::RTLD_NOW);
    assert_eq!(Loader::Native.value(h, "answer", 0), 0);
    Loader::Native.close(h);
}
