#![cfg(target_os = "linux")]
#![allow(unsafe_code)] // live host-glibc gettext oracle

//! Differential coverage for gettext with real `.mo` catalogs.
//!
//! fl's gettext family returned every msgid untranslated, so a user with a
//! translated locale saw English where glibc showed translations (found by
//! running /usr/bin/* --help under LANG=en_US.UTF-8: dpkg and friends
//! differed). This writes its own catalogs -- Polish (three plural forms,
//! a msgctxt entry), Japanese (one form) and a genuinely ISO-8859-1 German
//! catalog -- binds the same domain in glibc and in fl, and compares
//! dgettext/ngettext/dcgettext results across LANGUAGE chains, plural
//! counts, categories and bind_textdomain_codeset conversions.
//!
//! Skipped, with the reason printed, when the host has no `en_US.UTF-8`
//! (a C-family locale disables translation in both implementations).

use std::ffi::{CStr, CString, c_char, c_int, c_ulong};

use frankenlibc_abi::{locale_abi as fl, unistd_abi as fl_unistd};

unsafe extern "C" {
    #[link_name = "setlocale"]
    fn host_setlocale(category: c_int, locale: *const c_char) -> *mut c_char;
    #[link_name = "bindtextdomain"]
    fn host_bindtextdomain(domain: *const c_char, dir: *const c_char) -> *mut c_char;
    #[link_name = "bind_textdomain_codeset"]
    fn host_bind_textdomain_codeset(domain: *const c_char, codeset: *const c_char) -> *mut c_char;
    #[link_name = "dgettext"]
    fn host_dgettext(domain: *const c_char, msgid: *const c_char) -> *mut c_char;
    #[link_name = "dcgettext"]
    fn host_dcgettext(domain: *const c_char, msgid: *const c_char, category: c_int) -> *mut c_char;
    #[link_name = "dngettext"]
    fn host_dngettext(
        domain: *const c_char,
        msgid: *const c_char,
        msgid_plural: *const c_char,
        n: c_ulong,
    ) -> *mut c_char;
}

/// A little-endian `.mo` image; `entries` are (msgid, translation) bytes.
fn mo_image(entries: &[(&[u8], &[u8])]) -> Vec<u8> {
    let mut entries = entries.to_vec();
    entries.sort_by(|a, b| a.0.cmp(b.0));
    let n = entries.len();
    let originals = 28;
    let translations = originals + 8 * n;
    let strings = translations + 8 * n;
    let mut head = Vec::new();
    for word in [
        0x9504_12de_u32,
        0,
        n as u32,
        originals as u32,
        translations as u32,
        0,
        0,
    ] {
        head.extend_from_slice(&word.to_le_bytes());
    }
    let mut blob = Vec::new();
    let mut tables = [Vec::new(), Vec::new()];
    for (table, pick) in tables.iter_mut().zip([0usize, 1]) {
        for entry in &entries {
            let s = if pick == 0 { entry.0 } else { entry.1 };
            table.extend_from_slice(&(s.len() as u32).to_le_bytes());
            table.extend_from_slice(&((strings + blob.len()) as u32).to_le_bytes());
            blob.extend_from_slice(s);
            blob.push(0);
        }
    }
    [head, tables[0].clone(), tables[1].clone(), blob].concat()
}

fn write_catalog(root: &std::path::Path, language: &str, image: &[u8]) {
    let dir = root.join(language).join("LC_MESSAGES");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("fltest.mo"), image).unwrap();
}

/// One static header, an unsupported segment pair, and a plural message
/// containing two occurrences of <PRIu64>. The GNU hash table contains
/// the static header at bucket zero and space for the loader's expansion.
fn format_catalog(big: bool) -> Vec<u8> {
    let word = if big {
        u32::to_be_bytes
    } else {
        u32::to_le_bytes
    };
    let mut image = vec![0; 124];
    let mut store = |offset: usize, words: &[u32]| {
        for (dst, value) in image[offset..].chunks_exact_mut(4).zip(words) {
            dst.copy_from_slice(&word(*value));
        }
    };
    store(0, &[0x9504_12de, 1, 1, 48, 56, 7, 64, 2, 92, 2, 108, 116]);
    store(64, &[1]);
    let header =
        b"Content-Type: text/plain; charset=ISO-8859-1\nPlural-Forms: nplurals=2; plural=n!=1;\n\0";
    for (descriptor, data, includes_nul) in [
        (48, &b"\0"[..], false),
        (56, &header[..], false),
        (92, &b"PRIu64\0"[..], true),
        (100, &b"FUTURE\0"[..], true),
    ] {
        let at = image.len() as u32;
        let len = data.len() as u32 - u32::from(!includes_nul);
        image[descriptor..descriptor + 4].copy_from_slice(&word(len));
        image[descriptor + 4..descriptor + 8].copy_from_slice(&word(at));
        image.extend_from_slice(data);
    }
    let mut string = |slot: usize, runs: &[(&[u8], u32)]| {
        let literals = image.len() as u32;
        for (run, _) in runs {
            image.extend_from_slice(run);
        }
        image.resize(image.len().next_multiple_of(4), 0);
        let record = image.len() as u32;
        image[slot..slot + 4].copy_from_slice(&word(record));
        image.extend_from_slice(&word(literals));
        for (run, reference) in runs {
            image.extend_from_slice(&word(run.len() as u32));
            image.extend_from_slice(&word(*reference));
        }
    };
    string(108, &[(b"future ", 1), (b"!\0", u32::MAX)]);
    string(116, &[(b"unknown\0", u32::MAX)]);
    string(112, &[(b"%", 0), (b" byte\0%", 0), (b" bytes\0", u32::MAX)]);
    string(
        120,
        &[
            (b"entr\xe9e %", 0),
            (b" octet\0entr\xe9es %", 0),
            (b" octets\0", u32::MAX),
        ],
    );
    image
}

#[test]
fn system_dependent_messages_reject_invalid_offsets_and_terminators() {
    use frankenlibc_core::locale::gettext::MoCatalog;
    let source = format_catalog(false);
    let read = |offset| u32::from_le_bytes(source[offset..offset + 4].try_into().unwrap()) as usize;
    let key: &[u8] = if cfg!(target_pointer_width = "64") {
        b"%lu byte"
    } else {
        b"%llu byte"
    };
    let catalog = MoCatalog::parse(&source).unwrap();
    assert!(catalog.system_translation(key).is_some());
    assert!(catalog.system_translation(b"future !").is_none());
    for offset in [20, 32, 36, 40, 44] {
        let mut malformed = source.clone();
        malformed[offset..offset + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(MoCatalog::parse(&malformed).is_none());
    }
    let translation = read(120);
    for offset in [96, 112, 120, translation, translation + 4, translation + 8] {
        let mut malformed = source.clone();
        malformed[offset..offset + 4].copy_from_slice(&0xffff_fffeu32.to_le_bytes());
        let catalog = MoCatalog::parse(&malformed).unwrap();
        assert!(catalog.system_translation(key).is_none());
    }
    let mut no_nul = source.clone();
    let last_literal =
        read(translation) + read(translation + 4) + read(translation + 12) + read(translation + 20)
            - 1;
    no_nul[last_literal] = b'!';
    assert!(
        MoCatalog::parse(&no_nul)
            .unwrap()
            .system_translation(key)
            .is_none()
    );
}

#[test]
fn system_dependent_catalog_formats_match_host() {
    if run_gettext_test_in_child("system_dependent_catalog_formats_match_host") {
        return;
    }
    if unsafe { host_setlocale(libc::LC_ALL, c"en_US.UTF-8".as_ptr()) }.is_null() {
        return;
    }
    assert!(!unsafe { fl::setlocale(libc::LC_ALL, c"en_US.UTF-8".as_ptr()) }.is_null());
    let root = std::env::temp_dir().join(format!("fl_gettext_formats_{}", std::process::id()));
    let dir = CString::new(root.as_os_str().as_encoded_bytes()).unwrap();
    let domain = c"fltest";
    let format = if cfg!(target_pointer_width = "64") {
        "%lu"
    } else {
        "%llu"
    };
    let one = CString::new(format!("{format} byte")).unwrap();
    let many = CString::new(format!("{format} bytes")).unwrap();
    unsafe {
        host_bindtextdomain(domain.as_ptr(), dir.as_ptr());
        fl::bindtextdomain(domain.as_ptr(), dir.as_ptr());
    }
    for (language, big) in [("little", false), ("big", true)] {
        write_catalog(&root, language, &format_catalog(big));
        unsafe { std::env::set_var("LANGUAGE", language) };
        for (codeset, accent) in [(c"UTF-8", &b"\xc3\xa9"[..]), (c"ISO-8859-1", &b"\xe9"[..])] {
            unsafe {
                host_bind_textdomain_codeset(domain.as_ptr(), codeset.as_ptr());
                fl_unistd::bind_textdomain_codeset(domain.as_ptr(), codeset.as_ptr());
            }
            for n in [1, 2, 0] {
                let (suffix, unit) = if n == 1 {
                    ("e", "octet")
                } else {
                    ("es", "octets")
                };
                let expected = [
                    &b"entr"[..],
                    accent,
                    format!("{suffix} {format} {unit}").as_bytes(),
                ]
                .concat();
                let host =
                    unsafe { host_dngettext(domain.as_ptr(), one.as_ptr(), many.as_ptr(), n) };
                let ours = unsafe {
                    fl_unistd::dngettext(domain.as_ptr(), one.as_ptr(), many.as_ptr(), n)
                };
                assert_eq!(unsafe { CStr::from_ptr(host) }.to_bytes(), expected);
                assert_eq!(unsafe { CStr::from_ptr(ours) }.to_bytes(), expected);
                let again = unsafe {
                    fl_unistd::dngettext(domain.as_ptr(), one.as_ptr(), many.as_ptr(), n)
                };
                assert_eq!(ours, again);
            }
        }
    }
    std::fs::remove_dir_all(root).unwrap();
}

fn text(ptr: *const c_char) -> Option<String> {
    (!ptr.is_null()).then(|| {
        unsafe { CStr::from_ptr(ptr) }
            .to_string_lossy()
            .into_owned()
    })
}

const POLISH_HEADER: &[u8] = b"Content-Type: text/plain; charset=UTF-8\n\
Plural-Forms: nplurals=3; plural=(n==1 ? 0 : n%10>=2 && n%10<=4 && (n%100<10 || n%100>=20) ? 1 : 2);\n";

fn run_gettext_test_in_child(name: &str) -> bool {
    const CHILD: &str = "FRANKENLIBC_GETTEXT_CATALOG_CHILD";
    if std::env::var_os(CHILD).as_deref() == Some(std::ffi::OsStr::new(name)) {
        return false;
    }
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", name, "--nocapture", "--test-threads=1"])
        .env(CHILD, name)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("start isolated gettext catalog test");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let mut timed_out = false;
    while child.try_wait().unwrap().is_none() {
        if std::time::Instant::now() >= deadline {
            timed_out = true;
            let _ = child.kill();
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let output = child.wait_with_output().unwrap();
    assert!(
        !timed_out
            && output.status.success()
            && String::from_utf8_lossy(&output.stdout).contains("1 passed;"),
        "gettext catalog timeout={timed_out} status={}\n{}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    true
}

#[test]
fn gettext_catalogs_match_host_glibc() {
    if run_gettext_test_in_child("gettext_catalogs_match_host_glibc") {
        return;
    }
    let ok = !unsafe { host_setlocale(libc::LC_ALL, c"en_US.UTF-8".as_ptr()) }.is_null();
    if !ok {
        println!(
            "SKIP: host has no en_US.UTF-8 locale (locale -a); translation is off in C locales"
        );
        return;
    }
    assert!(
        !unsafe { fl::setlocale(libc::LC_ALL, c"en_US.UTF-8".as_ptr()) }.is_null(),
        "fl could not load en_US.UTF-8 although the host has it"
    );

    let root = std::env::temp_dir().join(format!("fl_gettext_catalogs_{}", std::process::id()));
    write_catalog(
        &root,
        "pl",
        &mo_image(&[
            (b"", POLISH_HEADER),
            (b"Hello", "Cześć".as_bytes()),
            (
                b"%d file\0%d files",
                "%d plik\0%d pliki\0%d plików".as_bytes(),
            ),
            (b"menu\x04Open", "Otwórz".as_bytes()),
        ]),
    );
    write_catalog(
        &root,
        "ja_JP",
        &mo_image(&[
            (
                b"",
                b"Content-Type: text/plain; charset=UTF-8\nPlural-Forms: nplurals=1; plural=0;\n",
            ),
            (b"%d file\0%d files", "%d ファイル".as_bytes()),
            (b"Only ja", "日本語のみ".as_bytes()),
        ]),
    );
    // Latin-1 bytes: "Grüß dich", "Tschüss «bald»".
    write_catalog(
        &root,
        "de",
        &mo_image(&[
            (b"", b"Content-Type: text/plain; charset=ISO-8859-1\n"),
            (b"Hello", b"Gr\xfc\xdf dich"),
            (b"Bye", b"Tsch\xfcss \xabbald\xbb"),
            (b"%d file\0%d files", b"%d Datei\0%d Dateien"),
        ]),
    );
    let dir = CString::new(root.to_str().unwrap()).unwrap();
    let domain = c"fltest";
    unsafe {
        host_bindtextdomain(domain.as_ptr(), dir.as_ptr());
        fl::bindtextdomain(domain.as_ptr(), dir.as_ptr());
    }

    let msgids: [&CStr; 7] = [
        c"Hello",
        c"Bye",
        c"Only ja",
        c"menu\x04Open",
        c"absent",
        c"",
        c"%d file",
    ];
    let counts: Vec<c_ulong> = (0..=30)
        .chain(100..=125)
        .chain([1_000_001, 4_294_967_297, c_ulong::MAX])
        .collect();
    let mut bad = Vec::new();
    let mut compared = 0usize;
    let mut translated = 0usize;
    let mut check = |what: String, host: *mut c_char, mine: *mut c_char, msgid: *const c_char| {
        compared += 1;
        let (h, m) = (text(host), text(mine));
        if host != msgid.cast_mut() && h.is_some() {
            translated += 1;
        }
        if h != m {
            bad.push(format!("{what}: glibc {h:?}, fl {m:?}"));
        }
    };

    for language in [
        "",
        "pl",
        "pl:ja_JP",
        "ja_JP.UTF-8:pl",
        "de",
        "xx:de",
        "C:pl",
        "pl_PL.UTF-8",
    ] {
        // SAFETY: this test binary runs this single test; nothing else reads
        // the environment concurrently.
        unsafe { std::env::set_var("LANGUAGE", language) };
        for msgid in msgids {
            let host = unsafe { host_dgettext(domain.as_ptr(), msgid.as_ptr()) };
            let mine = unsafe { fl::dgettext(domain.as_ptr(), msgid.as_ptr()) };
            check(
                format!("LANGUAGE={language} dgettext {msgid:?}"),
                host,
                mine,
                msgid.as_ptr(),
            );
            let host = unsafe { host_dcgettext(domain.as_ptr(), msgid.as_ptr(), libc::LC_TIME) };
            let mine =
                unsafe { fl_unistd::dcgettext(domain.as_ptr(), msgid.as_ptr(), libc::LC_TIME) };
            check(
                format!("LANGUAGE={language} LC_TIME {msgid:?}"),
                host,
                mine,
                msgid.as_ptr(),
            );
        }
        for &n in &counts {
            let (one, many) = (c"%d file", c"%d files");
            let host = unsafe { host_dngettext(domain.as_ptr(), one.as_ptr(), many.as_ptr(), n) };
            let mine =
                unsafe { fl_unistd::dngettext(domain.as_ptr(), one.as_ptr(), many.as_ptr(), n) };
            let untranslated = if n == 1 { one } else { many };
            check(
                format!("LANGUAGE={language} ngettext n={n}"),
                host,
                mine,
                untranslated.as_ptr(),
            );
        }
    }

    // Translations re-encoded into a bound codeset (glibc uses //TRANSLIT).
    for (language, codeset) in [("pl", c"ISO-8859-2"), ("de", c"UTF-8"), ("pl", c"ASCII")] {
        unsafe {
            std::env::set_var("LANGUAGE", language);
            host_bind_textdomain_codeset(domain.as_ptr(), codeset.as_ptr());
            fl_unistd::bind_textdomain_codeset(domain.as_ptr(), codeset.as_ptr());
        }
        for msgid in msgids {
            let host = unsafe { host_dgettext(domain.as_ptr(), msgid.as_ptr()) };
            let mine = unsafe { fl::dgettext(domain.as_ptr(), msgid.as_ptr()) };
            check(
                format!("LANGUAGE={language} codeset={codeset:?} {msgid:?}"),
                host,
                mine,
                msgid.as_ptr(),
            );
        }
    }
    unsafe { std::env::remove_var("LANGUAGE") };
    let _ = std::fs::remove_dir_all(&root);

    println!("{compared} lookups compared, {translated} translated by glibc");
    assert!(
        bad.is_empty(),
        "{} divergent:\n{}",
        bad.len(),
        bad.join("\n")
    );
    assert!(
        translated >= 200,
        "only {translated} lookups were translated; catalogs not found?"
    );
}

#[test]
fn gettext_plural_expressions_match_host_glibc() {
    if run_gettext_test_in_child("gettext_plural_expressions_match_host_glibc") {
        return;
    }
    type SetLocale = unsafe extern "C" fn(c_int, *const c_char) -> *mut c_char;
    type BindDomain = unsafe extern "C" fn(*const c_char, *const c_char) -> *mut c_char;
    type Plural =
        unsafe extern "C" fn(*const c_char, *const c_char, *const c_char, c_ulong) -> *mut c_char;
    // SAFETY: keep the explicit GNU provider live until all calls complete;
    // these are the public signatures of the three resolved symbols.
    let (provider, set_locale, bind_domain, plural) = unsafe {
        let provider = libc::dlopen(c"libc.so.6".as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL);
        assert!(!provider.is_null());
        let set_locale = libc::dlsym(provider, c"setlocale".as_ptr());
        let bind_domain = libc::dlsym(provider, c"bindtextdomain".as_ptr());
        let plural = libc::dlsym(provider, c"dngettext".as_ptr());
        assert!(!set_locale.is_null() && !bind_domain.is_null() && !plural.is_null());
        assert_ne!(plural as usize, fl_unistd::dngettext as *const () as usize);
        (
            provider,
            std::mem::transmute::<*mut libc::c_void, SetLocale>(set_locale),
            std::mem::transmute::<*mut libc::c_void, BindDomain>(bind_domain),
            std::mem::transmute::<*mut libc::c_void, Plural>(plural),
        )
    };
    let root = std::env::temp_dir().join(format!(
        "fl_gettext_plural_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    // A private LC_MESSAGES image enables actual catalog lookup without
    // depending on installed en_US packages or accepting an untranslated skip.
    let locales = root.join("locales");
    let locale = c"fl_plural_fixture";
    let messages = locales.join(locale.to_str().unwrap()).join("LC_MESSAGES");
    std::fs::create_dir_all(&messages).unwrap();
    let mut locale_image = Vec::new();
    for word in [0x2003_1110u32, 5, 28, 34, 40, 41, 42] {
        locale_image.extend_from_slice(&word.to_ne_bytes());
    }
    locale_image.extend_from_slice(b"^[yY]\0^[nN]\0\0\0UTF-8\0");
    std::fs::write(messages.join("SYS_LC_MESSAGES"), locale_image).unwrap();
    // SAFETY: environment and locale changes are confined to the named child.
    unsafe {
        std::env::set_var("LOCPATH", &locales);
        std::env::set_var("LANGUAGE", "zz");
        assert!(!set_locale(libc::LC_MESSAGES, locale.as_ptr()).is_null());
        assert!(!fl::setlocale(libc::LC_MESSAGES, locale.as_ptr()).is_null());
    }
    let directory = CString::new(root.as_os_str().as_encoded_bytes()).unwrap();
    let catalog_dir = root.join("zz").join("LC_MESSAGES");
    std::fs::create_dir_all(&catalog_dir).unwrap();
    let forms = (0..32).map(|n| format!("form-{n}")).collect::<Vec<_>>();
    let translations = forms.join("\0");
    let mut expressions = [
        "n != 1",
        "n > 1",
        "n == 1 ? 0 : n % 10 >= 2 && n % 10 <= 4 && (n % 100 < 10 || n % 100 >= 20) ? 1 : 2",
        "n == 0 ? 0 : n == 1 ? 1 : n == 2 ? 2 : n % 100 >= 3 && n % 100 <= 10 ? 3 : n % 100 >= 11 ? 4 : 5",
        "3 + (n == 1 ? 5 : 7) * 2",
        "n ? 3 + (n == 1 ? 4 : 5) : 6",
        "(n ? 2 : 4) + (n == 1 ? 3 : 5)",
        "2 + (n || 4) * 3",
        "2 + (n && 4) * 3",
        "n && (n == 1 || n == 2)",
        "n || n == 1 && 7",
        "n == 0 || n == 1 ? 3 : 4",
        "n ? n == 1 ? 3 : 4 : 5",
        "n && 0 || 2 && 3",
        "20 / 2 / 2 - n",
        "10 - 3 - n",
        "!n + !!n * 3",
        "n != 0 && 10 / n",
        "n == 0 || 7 % n",
        "n ? 10 / n : 9",
        "(n + 18446744073709551615) % 32",
        "n * 18446744073709551615 % 32",
    ]
    .map(str::to_owned)
    .to_vec();
    expressions.push(format!("{}n{}", "1 + (".repeat(24), ")".repeat(24)));
    // Keep GNU differential lengths within its own safe evaluator depth.
    // The 100,000-operator safety regression is exercised separately in core.
    for count in [64, 256, 1024] {
        expressions.push(format!("{}n != 1", "0 + ".repeat(count)));
        expressions.push(format!("{}n != 1", "0 || ".repeat(count)));
        expressions.push(format!("{}n != 1", "1 && ".repeat(count)));
    }
    let counts = (0..=125)
        .chain([1_000_001, 4_294_967_297, c_ulong::MAX])
        .collect::<Vec<_>>();
    let mut compared = 0;
    for (case, expression) in expressions.iter().enumerate() {
        let domain = CString::new(format!("fl_plural_{case}")).unwrap();
        let header = format!(
            "Content-Type: text/plain; charset=UTF-8\nPlural-Forms: nplurals=32; plural={expression};\n"
        );
        std::fs::write(
            catalog_dir.join(format!("{}.mo", domain.to_str().unwrap())),
            mo_image(&[
                (b"", header.as_bytes()),
                (b"one\0many", translations.as_bytes()),
            ]),
        )
        .unwrap();
        unsafe {
            assert!(!bind_domain(domain.as_ptr(), directory.as_ptr()).is_null());
            assert!(!fl::bindtextdomain(domain.as_ptr(), directory.as_ptr()).is_null());
        }
        for &n in &counts {
            let expected = unsafe { plural(domain.as_ptr(), c"one".as_ptr(), c"many".as_ptr(), n) };
            let actual = unsafe {
                fl_unistd::dngettext(domain.as_ptr(), c"one".as_ptr(), c"many".as_ptr(), n)
            };
            let expected = text(expected).expect("GNU plural result");
            assert!(
                expected.starts_with("form-"),
                "GNU did not load case {case}"
            );
            assert_eq!(
                text(actual).as_deref(),
                Some(expected.as_str()),
                "case {case}, n={n}"
            );
            compared += 1;
        }
    }
    assert_eq!(compared, expressions.len() * counts.len());
    println!("GETTEXT_PLURAL_COMPARED={compared}");
    // SAFETY: no GNU function pointer is used after releasing this handle.
    unsafe { libc::dlclose(provider) };
}

#[cfg(feature = "conformance-testing")]
#[test]
fn secure_startup_gettext_language_cannot_escape_catalog_root() {
    if run_gettext_test_in_child("secure_startup_gettext_language_cannot_escape_catalog_root") {
        return;
    }
    use frankenlibc_abi::stdlib_abi::set_secure_auxv_for_conformance;

    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root =
        std::env::temp_dir().join(format!("fl_gettext_secure_{}_{unique}", std::process::id()));
    let trusted = root.join("trusted");
    let header =
        b"Content-Type: text/plain; charset=UTF-8\nPlural-Forms: nplurals=2; plural=(n != 1);\n";
    for (language, translation) in [
        ("trusted/safe", b"inside" as &[u8]),
        ("escape", b"outside"),
        ("", b"parent"),
        ("trusted/nested/safe", b"nested"),
    ] {
        write_catalog(
            &root,
            language,
            &mo_image(&[
                (b"", header),
                (b"Hello", translation),
                (b"one\0many", b"one translated\0many translated"),
            ]),
        );
    }

    // A private alias of the compiled C.UTF-8 LC_MESSAGES data supplies a
    // non-C locale name without relying on installed en_US locale packages.
    // This is the documented native-endian header, five offsets and strings.
    let locales = root.join("locales");
    let locale = c"fl_secure_gettext";
    let messages = locales.join(locale.to_str().unwrap()).join("LC_MESSAGES");
    std::fs::create_dir_all(&messages).unwrap();
    let mut locale_image = Vec::new();
    for word in [0x2003_1110u32, 5, 28, 34, 40, 41, 42] {
        locale_image.extend_from_slice(&word.to_ne_bytes());
    }
    locale_image.extend_from_slice(b"^[yY]\0^[nN]\0\0\0UTF-8\0");
    std::fs::write(messages.join("SYS_LC_MESSAGES"), locale_image).unwrap();

    // SAFETY: only this named test runs in the isolated child. The actual auxv
    // cache is modeled; this is not a claim of a privileged kernel-exec test.
    unsafe {
        set_secure_auxv_for_conformance(Some(0));
        std::env::set_var("LOCPATH", &locales);
        assert!(!fl::setlocale(libc::LC_MESSAGES, locale.as_ptr()).is_null());
    }
    let domain = c"fltest";
    let directory = CString::new(trusted.as_os_str().as_encoded_bytes()).unwrap();
    assert!(!unsafe { fl::bindtextdomain(domain.as_ptr(), directory.as_ptr()) }.is_null());

    for secure in [Some(0), Some(1), Some(17), None, Some(0)] {
        unsafe { set_secure_auxv_for_conformance(secure) };
        for (language, expected) in [
            ("safe", "inside"),
            ("missing:safe", "inside"),
            ("../escape:safe", "inside"),
            ("..:safe", "inside"),
            ("safe/../../escape:safe", "inside"),
            ("/../escape:safe", "inside"),
            ("nested/safe:safe", "inside"),
            ("..@modifier:safe", "inside"),
            ("../escape", "Hello"),
            ("..", "Hello"),
            ("C:../escape:safe", "Hello"),
        ] {
            unsafe {
                std::env::set_var("LANGUAGE", language);
                // GNU caches known translations until its catalog counter is
                // advanced. Keep that contract while checking a fresh search.
                assert!(!fl::textdomain(domain.as_ptr()).is_null());
            }
            for _ in 0..2 {
                let actual = unsafe { fl::dgettext(domain.as_ptr(), c"Hello".as_ptr()) };
                assert_eq!(
                    text(actual).as_deref(),
                    Some(expected),
                    "AT_SECURE={secure:?}, LANGUAGE={language:?}"
                );
                let plural = unsafe {
                    fl_unistd::dngettext(domain.as_ptr(), c"one".as_ptr(), c"many".as_ptr(), 2)
                };
                assert_eq!(
                    text(plural).as_deref(),
                    Some(if expected == "inside" {
                        "many translated"
                    } else {
                        "many"
                    }),
                    "plural AT_SECURE={secure:?}, LANGUAGE={language:?}"
                );
            }
        }
    }
}
