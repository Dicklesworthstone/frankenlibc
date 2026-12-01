fn main() {
    // The kernel enters this ELF object directly. There is no earlier loader
    // to bind PLT/GOT references or run the system CRT's startup objects.
    println!("cargo:rustc-link-arg-cdylib=-nostdlib");
    println!("cargo:rustc-link-arg-cdylib=-Wl,-Bsymbolic,-e,_start,-z,defs");
    println!("cargo:rustc-link-arg-cdylib=-Wl,-soname,ld-frankenlibc.so");
}
