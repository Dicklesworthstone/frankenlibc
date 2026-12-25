"""Regression controls for the release ABI drift gate."""

import hashlib
import ipaddress
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import sysconfig
import tempfile
import unittest
from pathlib import Path

from audit_abi_exports import (
    Export, abi_environment, arm_binding_errors, compare, compiler_exports, expected_exports, exports, inventory_errors, name_drift,
    allocator_tls_references, inspect_release_elf, linkage_changes, non_exported_definitions, parse_elf,
    check_category, consumer_report, image_binding_check, image_configuration, nis_coverage, qualify_startup_scopes, read_library,
    release_elf_errors, release_elf_evidence,
)
from generate_runtime_env_inventory import SCAN_ROOTS, build_inventory, scan_sources
from link_replacement import MAP, arm_objcopy, partition, read_reference
from generate_stub_todo_debt_census import check_nis_xdr_dispatch
from link_standalone import (
    RESTRICTED_NIS, check_arm_loader, companion_errors, dynamic, dynamic_imports, executable_entry, identity, nis_imports,
    INTERPRETER_ALIASES, MAX_STATIC_TLS_MODULES, STARTUP_RELOCATIONS, LinkPlan, interpreter_metadata,
    link_providers, plt_only_rows, provider_abi, startup_errors, startup_scopes, unsupported_loader_requirements, version_needs,
)
from ws8_build import verify_termios_imports


HEADER = """ELF Header:
  Class: ELF64
  Type: DYN (Shared object file)
  Machine: Advanced Micro Devices X86-64
Symbol table '.dynsym' contains 6 entries:
 Num: Value Size Type Bind Vis Ndx Name
   0: 0000 0 NOTYPE LOCAL DEFAULT UND
   1: 0000 0 FUNC WEAK DEFAULT UND imported@V2 (2)
   2: 0000 0 OBJECT GLOBAL DEFAULT ABS V1
   3: 1000 8 FUNC GLOBAL DEFAULT 1 convert@V1
   4: 2000 9 FUNC GLOBAL DEFAULT 1 convert@@V2
   5: 0010 4 TLS GLOBAL DEFAULT 2 errno

Version definition section '.gnu.version_d' contains 2 entries:
  0000: Rev: 1 Flags: none Index: 2 Cnt: 1 Name: V1
  0010: Rev: 1 Flags: none Index: 3 Cnt: 1 Name: V2
Version needs section '.gnu.version_r' contains 1 entry:
  0000: Name: V2 Flags: none Version: 2
"""


class ImageAudit(unittest.TestCase):
    def setUp(self):
        self.work = Path(tempfile.mkdtemp(prefix="abi-image-"))

    def image(self, policy="hosts: files\n", *, hosts=True, resolver=None):
        root = Path(tempfile.mkdtemp(dir=self.work))
        etc = root / "etc"
        etc.mkdir()
        if policy is not None:
            (etc / "nsswitch.conf").write_text(policy)
        if hosts:
            (etc / "hosts").write_text("192.0.2.81 image-test.invalid\n")
        if resolver is not None:
            (etc / "resolv.conf").write_text(resolver)
        (root / "usr/lib/locale").mkdir(parents=True)
        return root

    def test_selects_configured_sources_only(self):
        root = self.image("hosts: stale\nhosts: files [ !UNAVAIL = return ] # dns\n")
        result = image_configuration(root, ["C", "POSIX", "C.UTF-8", "C.utf8"])
        self.assertEqual(result["errors"], [])
        self.assertEqual(result["hosts_policy"], "files [ !UNAVAIL = return ]")
        self.assertEqual(set(result["files_sha256"]), {"etc/nsswitch.conf", "etc/hosts"})
        self.assertEqual(set(result["locales"].values()), {"builtin"})
        self.assertEqual(len(result["locales"]), 4)
        self.assertEqual(result["builtin_utf8_ctype"], "internal")
        dns = self.image("hosts: dns", hosts=False, resolver="nameserver ::1\nnameserver 127.0.0.53\n")
        result = image_configuration(dns, None)
        self.assertFalse(result["blocked"])
        self.assertEqual(result["nameservers"], ["::1", "127.0.0.53"])
        self.assertNotIn("etc/hosts", result["files_sha256"])
        self.assertEqual(result["locales"], {"C.UTF-8": "builtin"})

    def test_host_conf_multi_uses_only_the_image(self):
        root = self.image()
        path = root / "etc/host.conf"
        result = image_configuration(root, None)
        self.assertFalse(result["hosts_multi"])
        self.assertNotIn("etc/host.conf", result["files_sha256"])
        for data, multi in (
            (b"", False),
            (b"# multi on\nreorder off\n", False),
            (b"multi off\n\tMULTI\tOn # both addresses\r\n", True),
            (b"multi on\nmulti off", False),
        ):
            with self.subTest(data=data):
                path.write_bytes(data)
                result = image_configuration(root, None)
                self.assertEqual(result["errors"], [])
                self.assertIs(result["hosts_multi"], multi)
                self.assertEqual(result["files_sha256"]["etc/host.conf"], hashlib.sha256(data).hexdigest())

    def test_host_conf_rejects_unqualified_policy_and_external_paths(self):
        for directive in (b"multi", b"multi yes", b"multi on extra", b"multi\von", b"reorder on", b"trim .test"):
            with self.subTest(directive=directive):
                root = self.image()
                (root / "etc/host.conf").write_bytes(b"multi on\n" + directive)
                result = image_configuration(root, None)
                self.assertTrue(result["blocked"])
                self.assertNotIn("hosts_multi", result)
                self.assertIn("etc/host.conf:2", result["errors"][0])
        for target in ("missing", "../../../host.conf"):
            with self.subTest(target=target):
                root = self.image(hosts=False)
                (root / "etc/host.conf").symlink_to(target)
                result = image_configuration(root, None)
                self.assertTrue(result["blocked"])
                self.assertIn("missing image file etc/hosts", result["errors"])
                self.assertTrue(any("etc/host.conf" in err for err in result["errors"]))
                self.assertNotIn("etc/host.conf", result["files_sha256"])

    def test_missing_and_unavailable_sources_remain_visible(self):
        for policy, resolver, expected in (
            (None, None, "missing image file etc/resolv.conf"),
            ("hosts: dns", "# nameserver ::1", "no explicit nameserver"),
            ("hosts: dns", "nameserver invalid\nnameserver 127.0.0.1", "invalid nameserver"),
            ("hosts: files remote [UNAVAIL=continue]", None, "libnss_remote.so.2"),
            ("hosts: files [SUCCESS=merge] dns", None, "unsupported hosts merge"),
            ("hosts: files [unknown=return]", None, "invalid hosts status"),
            ("hosts: files [NOTFOUND=return", None, "invalid hosts policy"),
            ("hosts:", None, "empty hosts policy"),
        ):
            with self.subTest(policy=policy, resolver=resolver):
                result = image_configuration(self.image(policy, resolver=resolver), None)
                self.assertTrue(result["blocked"])
                self.assertIn(expected, " ".join(result["errors"]))
        missing = self.image("hosts: files absent", hosts=False)
        self.assertEqual(set(image_configuration(missing, None)["errors"]),
                         {"missing image file etc/hosts", "unsupported hosts module libnss_absent.so.2"})

    def test_only_runtime_nameserver_tokens_count_as_explicit(self):
        # __res_ninit silently falls back to loopback if every directive
        # is ignored. The image must actually supply a usable directive.
        for separator in ("\r", "\f", "\v"):
            with self.subTest(separator=separator):
                ignored = f"nameserver{separator}192.0.2.111\n"
                result = image_configuration(self.image("hosts: dns", resolver=ignored), None)
                self.assertEqual(result["nameservers"], [])
                self.assertTrue(result["blocked"])
                self.assertIn("no explicit nameserver in etc/resolv.conf", result["errors"])
                mixed = ignored + "\fnameserver \t192.0.2.112\r\nnameserver\t::1\n"
                mixed += "nameserver 192.0.2.113\nnameserver 192.0.2.114\n"
                result = image_configuration(self.image("hosts: dns", resolver=mixed), None)
                self.assertFalse(result["blocked"], result)
                self.assertEqual(result["nameservers"], ["192.0.2.112", "::1", "192.0.2.113"])
        for line in ("\vnameserver 192.0.2.111", "nameserver 192.0.2.111\v"):
            result = image_configuration(self.image("hosts: dns", resolver=line), None)
            self.assertTrue(result["blocked"], result)
            self.assertEqual(result["nameservers"], [])

    def test_nameserver_scope_ids_and_target_interfaces(self):
        for token, expected, interfaces in (
            ("fe80::53%00003", "fe80::53%3", []),
            ("fe80::53%0", "fe80::53", []),
            ("2001:db8::53%4294967295", "2001:db8::53%4294967295", []),
            ("fe80::53%image0", "fe80::53%image0", ["image0"]),
            ("ff01::53%lo", "ff01::53%lo", ["lo"]),
            ("ff12::53%image0", "ff12::53%image0", ["image0"]),
        ):
            with self.subTest(token=token):
                result = image_configuration(self.image("hosts: dns", resolver=f"nameserver {token}\n"), None)
                self.assertFalse(result["blocked"], result)
                self.assertEqual(result["nameservers"], [expected])
                self.assertEqual(result.get("nameserver_interfaces", []), interfaces)

    def test_invalid_nameserver_scope_still_consumes_a_server_slot(self):
        for token in ("fe80::53%4294967296", "fe80::53%", "fe80::53%bad%scope", "fe80::53%123456789abcdefg",
                      "2001:db8::53%lo", "::ffff:a9fe:1%lo", "ff05::53%lo", "fe80::53%" + "9" * 5000):
            with self.subTest(token=token[:40]):
                data = (f"nameserver {token}\nnameserver 192.0.2.1\n"
                        "nameserver 192.0.2.2\nnameserver 192.0.2.3\n")
                result = image_configuration(self.image("hosts: dns", resolver=data), None)
                self.assertTrue(result["blocked"])
                self.assertIn("invalid nameserver scope", result["errors"][0])
                server, *rest = result["nameservers"]
                self.assertEqual(ipaddress.IPv6Address(server), ipaddress.IPv6Address(token.partition("%")[0]))
                self.assertEqual(rest, ["192.0.2.1", "192.0.2.2"])
        data = "nameserver 192.0.2.1%lo\nnameserver 192.0.2.2\n"
        result = image_configuration(self.image("hosts: dns", resolver=data), None)
        self.assertTrue(result["blocked"])
        self.assertEqual(result["nameservers"], ["192.0.2.2"])

    def test_hosts_whitespace_cannot_hide_default_dns(self):
        # The native scanner does not treat vertical tabs as whitespace.
        for policy in ("\vhosts: files", "hosts:\vfiles", "hosts: files [SUCCESS=\vreturn]"):
            with self.subTest(policy=policy):
                result = image_configuration(self.image(policy), None)
                self.assertTrue(result["blocked"], result)
        override = self.image("hosts: dns\vfiles\n\fhosts:\tfiles # ignored\v")
        self.assertFalse(image_configuration(override, None)["blocked"])

    def test_no_audit_host_fallback(self):
        root = self.image(hosts=False)
        (root / "etc/hosts").symlink_to("/etc/hosts")
        report = image_configuration(root, ["en_US.UTF-8"])
        self.assertTrue(report["blocked"])
        self.assertNotIn("etc/hosts", report["files_sha256"])
        self.assertIn("etc/hosts resolves outside image", report["errors"])
        self.assertEqual(report["locales"]["en_US.UTF-8"], "unsupported")
        with self.assertRaisesRegex(ValueError, "invalid locale name"):
            image_configuration(root, ["../../other"])

    def test_external_nss_sources_and_inherited_databases_block_the_image(self):
        config = ("hosts: files\npasswd: files externalusers\nservices: db files\n"
                  "netgroup: nis\ngroup: files [SUCCESS=merge] my.domain\n")
        result = image_configuration(self.image(config), None)
        self.assertTrue(result["blocked"])
        for key, module in (("passwd", "externalusers"), ("shadow", "externalusers"),
                            ("group", "my.domain"), ("initgroups", "my.domain"),
                            ("services", "db"), ("netgroup", "nis")):
            with self.subTest(key=key):
                self.assertIn(f"unsupported {key} module libnss_{module}.so.2", result["errors"])
        self.assertEqual(result["nss_sources"]["services"], ["db", "files"])

    def test_only_effective_nss_policies_select_modules(self):
        config = ("hosts: files\npasswd: remote\npasswd: files # nis\n"
                  "group: files [ !UNAVAIL = continue SUCCESS=merge ]\n"
                  "initgroups: files\naliases: files\nservices: files\n")
        result = image_configuration(self.image(config), None)
        self.assertFalse(result["blocked"], result)
        self.assertEqual(result["nss_sources"]["shadow"], ["files"])
        self.assertEqual(result["nss_sources"]["initgroups"], ["files"])
        self.assertEqual(set(result["files_sha256"]), {"etc/nsswitch.conf", "etc/hosts"})
        # A malformed override cannot hide an earlier working module.
        bad = config + "passwd: external\npasswd: files [UNKNOWN=return]\nshadow: files\n"
        result = image_configuration(self.image(bad), None)
        self.assertTrue(result["blocked"])
        self.assertEqual(result["nss_sources"]["passwd"], ["external"])
        self.assertEqual(result["nss_sources"]["shadow"], ["files"])
        self.assertIn("unsupported passwd module libnss_external.so.2", result["errors"])

    def test_nss_files_dns_and_compat_are_database_specific(self):
        for database in ("gshadow", "publickey", "services", "protocols",
                         "ethers", "rpc", "netgroup", "aliases"):
            with self.subTest(database=database):
                result = image_configuration(self.image(f"hosts: files\n{database}: dns\n"), None)
                self.assertIn(f"unsupported {database} module libnss_dns.so.2", result["errors"])
        networks = "hosts: files\nnetworks: files dns\n"
        missing = image_configuration(self.image(networks), None)
        self.assertIn("missing image file etc/resolv.conf", missing["errors"])
        result = image_configuration(self.image(networks, resolver="nameserver 127.0.0.1\n"), None)
        self.assertFalse(result["blocked"], result)
        self.assertEqual(result["nss_sources"]["networks"], ["files", "dns"])
        self.assertEqual(result["nameservers"], ["127.0.0.1"])
        accounts = "hosts: files\npasswd: compat\ngroup: compat\n"
        result = image_configuration(self.image(accounts), None)
        for key in ("passwd_compat", "shadow_compat", "group_compat"):
            self.assertIn(f"unsupported {key} module libnss_nis.so.2", result["errors"])
        local = accounts + "passwd_compat: files\nshadow_compat: files\ngroup_compat: files\n"
        self.assertFalse(image_configuration(self.image(local), None)["blocked"])
        invalid = image_configuration(self.image(local + "group_compat: compat\n"), None)
        self.assertTrue(invalid["blocked"])

    def archive(self, *names):
        # Package existing GNU category files under a test-only name. No
        # locale source compilation or changes to the system archive.
        root = self.image()
        sources = [self.work / name for name in names]
        for source in sources:
            shutil.copytree("/usr/lib/locale/C.utf8", source)
        subprocess.run(["localedef", f"--prefix={root}", "--add-to-archive", *sources],
                       check=True, capture_output=True, timeout=15)
        archive = root / "usr/lib/locale/locale-archive"
        listing = subprocess.check_output(["localedef", "--list-archive", archive], text=True, timeout=10)
        self.assertCountEqual(listing.splitlines(), names)
        return root, archive

    def test_distinct_image_archives_and_unpacked_data(self):
        first, one = self.archive("qt_QT.utf8")
        second, two = self.archive("qz_QZ.utf8")
        for root, path, present, absent in ((first, one, "qt_QT.UTF-8", "qz_QZ.UTF-8"),
                                             (second, two, "qz_QZ.UTF-8", "qt_QT.UTF-8")):
            ok = image_configuration(root, [present])
            self.assertFalse(ok["blocked"], ok)
            self.assertEqual(ok["locales"], {present: "archive"})
            self.assertEqual(ok["files_sha256"]["usr/lib/locale/locale-archive"],
                             hashlib.sha256(path.read_bytes()).hexdigest())
            wrong = image_configuration(root, [present, absent])
            self.assertTrue(wrong["blocked"])
            self.assertEqual(wrong["locales"], {present: "archive", absent: "unsupported"})
        root = self.image()
        shutil.copytree(self.work / "qt_QT.utf8", root / "usr/lib/locale/qt_QT.utf8")
        result = image_configuration(root, ["qt_QT.UTF-8"])
        self.assertFalse(result["blocked"], result)
        self.assertEqual(result["locales"], {"qt_QT.UTF-8": "directory"})
        self.assertEqual(len(result["files_sha256"]), 14)

    def test_builtin_utf8_tables_follow_archive_then_directory(self):
        relative = "usr/lib/locale/C.utf8/LC_CTYPE"
        root, archive = self.archive("C.utf8")
        # A broken directory must not shadow a selected archive entry.
        path = root / relative
        path.parent.mkdir()
        path.write_bytes(b"bad")
        for requested in (None, ["C.utf8"], ["C.UTF-8", "C.utf8"]):
            with self.subTest(requested=requested):
                result = image_configuration(root, requested)
                self.assertFalse(result["blocked"], result)
                self.assertEqual(result["builtin_utf8_ctype"], "archive")
                self.assertNotIn(relative, result["files_sha256"])
                self.assertEqual(result["files_sha256"]["usr/lib/locale/locale-archive"],
                                 hashlib.sha256(archive.read_bytes()).hexdigest())
        # An unrelated archive does not supply these tables.
        other, _ = self.archive("qt_QT.utf8")
        path = other / relative
        path.parent.mkdir()
        shutil.copyfile("/usr/lib/locale/C.utf8/LC_CTYPE", path)
        result = image_configuration(other, ["C.utf8", "qt_QT.UTF-8"])
        self.assertFalse(result["blocked"], result)
        self.assertEqual(result["builtin_utf8_ctype"], "directory")
        self.assertEqual(result["locales"], {"C.utf8": "builtin", "qt_QT.UTF-8": "archive"})
        self.assertEqual(result["files_sha256"][relative], hashlib.sha256(path.read_bytes()).hexdigest())

    def test_builtin_utf8_rejects_bad_tables_but_c_and_posix_ignore_them(self):
        data = Path("/usr/lib/locale/C.utf8/LC_CTYPE").read_bytes()
        width, name = struct.unpack_from("<II", data, 8 + 13 * 4)
        classes, = struct.unpack_from("<I", data, 8 + 17 * 4)
        for error in ("truncated", "MB_CUR_MAX", "CODESET", "wide character"):
            with self.subTest(error=error):
                root = self.image()
                path = root / "usr/lib/locale/C.utf8/LC_CTYPE"
                path.parent.mkdir()
                bad = bytearray(data)
                if error == "truncated":
                    bad = bad[:7]
                elif error == "MB_CUR_MAX":
                    struct.pack_into("<I", bad, width, 4)
                elif error == "CODESET":
                    bad[name:name + 6] = b"ASCII\0"
                    struct.pack_into("<I", bad, width, 1)
                else:
                    struct.pack_into("<I", bad, classes, 0xffffffff)
                path.write_bytes(bad)
                report = image_configuration(root, ["C", "C.utf8", "C.UTF-8"])
                self.assertTrue(report["blocked"], report)
                self.assertIn(error, " ".join(report["errors"]))
                self.assertEqual(report["builtin_utf8_ctype"], "unsupported")
                self.assertEqual(report["locales"], {"C": "builtin", "C.utf8": "unsupported",
                                                     "C.UTF-8": "unsupported"})
                plain = image_configuration(root, ["C", "POSIX"])
                self.assertFalse(plain["blocked"], plain)
                self.assertNotIn("builtin_utf8_ctype", plain)
                self.assertNotIn("usr/lib/locale/C.utf8/LC_CTYPE", plain["files_sha256"])

    def test_archive_lookup_follows_collisions_and_rejects_unreachable_names(self):
        # With localedef's default 907 slots both names start at 404. The
        # second remains reachable by following its probe step of 21.
        root, archive = self.archive("qt_AA.utf8", "qt_XP.utf8")
        requested = ["qt_AA.UTF-8", "qt_XP.UTF-8"]
        result = image_configuration(root, requested)
        self.assertFalse(result["blocked"], result)
        self.assertEqual(result["locales"], dict.fromkeys(requested, "archive"))
        data = archive.read_bytes()
        table, _, slots = struct.unpack_from("<III", data, 8)
        entries = [at for at in range(table, table + slots * 12, 12)
                   if struct.unpack_from("<I", data, at + 4)[0]]
        first, second = entries
        if slots == 907:
            self.assertEqual(entries, [table + 404 * 12, table + 425 * 12])
        for problem in ("wrong hash", "moved entry"):
            with self.subTest(problem=problem):
                broken = bytearray(data)
                if problem == "wrong hash":
                    broken[second] ^= 1
                else:
                    empty = next(at for at in range(table, table + slots * 12, 12) if at not in entries)
                    broken[empty:empty + 12] = data[first:first + 12]
                    broken[first:first + 12] = bytes(12)
                root = self.image()
                (root / "usr/lib/locale/locale-archive").write_bytes(broken)
                # The moved first name leaves a hole before the second.
                # Test the otherwise intact second name by itself.
                names = ["qt_XP.UTF-8"] if slots == 907 else requested
                result = image_configuration(root, [*names, "C"])
                self.assertTrue(result["blocked"], result)
                self.assertIn("locale archive index", " ".join(result["errors"]))
                self.assertEqual(result["locales"]["C"], "builtin")

    def test_rejects_bad_archive_before_reading_category_data(self):
        _, archive = self.archive("qt_QT.utf8")
        data = archive.read_bytes()
        records = struct.unpack_from("<I", data, 32)[0]
        ctype = struct.unpack_from("<I", data, records + 4)[0]
        for offset, expected in ((0, "archive format"), (16, "archive tables"),
                                 (records + 4, "truncated LC_CTYPE"), (ctype, "unsupported LC_CTYPE"),
                                 (ctype + 4, "unsupported LC_CTYPE"), (ctype + 8, "invalid LC_CTYPE item offset")):
            with self.subTest(offset=offset):
                root = self.image()
                broken = bytearray(data)
                struct.pack_into("<I", broken, offset, 0xffffffff)
                (root / "usr/lib/locale/locale-archive").write_bytes(broken)
                result = image_configuration(root, ["qt_QT.UTF-8"])
                self.assertTrue(result["blocked"])
                self.assertIn(expected, " ".join(result["errors"]))
                self.assertFalse(image_configuration(root, ["C"])["blocked"])

    def test_locale_conversion_requires_a_supported_codeset_and_width(self):
        # Valid offsets alone cannot distinguish a working locale from a
        # stateful iconv encoding or a codec with the wrong MB_CUR_MAX.
        def category(name, width):
            return struct.pack("<18I", 0x20090720, 15, *([68] * 14), 72, width) + name + b"\0"

        for label, width in ((b"uTf-8", 6), (b"ISO-8859-1", 1), (b"US-ASCII", 1),
                             (b"CP932", 2), (b"SJIS-OPEN", 2), (b"EUC_JP", 3), (b"GB18030", 4)):
            with self.subTest(label=label):
                data = category(label, width)
                check_category(data, 0, 0, len(data))
                wrong = category(label, width + 1)
                with self.assertRaisesRegex(ValueError, "MB_CUR_MAX"):
                    check_category(wrong, 0, 0, len(wrong))
        for label in (b"", b"UNKNOWN", b"CP1258", b"TSCII", b"ISO-2022-JP", b"ASCII//IGNORE"):
            data = category(label, 1)
            with self.subTest(label=label), self.assertRaisesRegex(ValueError, "unsupported LC_CTYPE CODESET"):
                check_category(data, 0, 0, len(data))

    def test_ctype_fields_cannot_spill_into_next_archive_category(self):
        _, archive = self.archive("qt_QT.utf8")
        data = archive.read_bytes()
        records, = struct.unpack_from("<I", data, 32)
        start, length = struct.unpack_from("<II", data, records + 4)
        width, name = struct.unpack_from("<II", data, start + 8 + 13 * 4)
        for codeset, field, value, error in (
            (b"ASCII", 4, 14, "missing LC_CTYPE CODESET"),
            (b"ASCII", 8 + 13 * 4, length - 2, "truncated LC_CTYPE MB_CUR_MAX"),
            (b"ASCII", 8 + 14 * 4, length - 3, "unterminated LC_CTYPE CODESET"),
            (b"UTF-8", 8 + 13 * 4, length - 2, "truncated LC_CTYPE MB_CUR_MAX"),
            (b"UTF-8", width, 4, "MB_CUR_MAX 4 for b'UTF8', expected 6"),
        ):
            with self.subTest(codeset=codeset, error=error):
                broken = bytearray(data)
                broken[start + name:start + name + 6] = codeset + b"\0"
                if field == 8 + 14 * 4:
                    broken[start + length - 3:start + length] = b"GBK"
                struct.pack_into("<I", broken, start + field, value)
                root = self.image()
                (root / "usr/lib/locale/locale-archive").write_bytes(broken)
                result = image_configuration(root, ["qt_QT.UTF-8", "C"])
                self.assertTrue(result["blocked"])
                self.assertEqual(result["locales"], {"qt_QT.UTF-8": "unsupported", "C": "builtin"})
                self.assertIn(error, " ".join(result["errors"]))

    def test_unpacked_locale_with_wrong_codec_width(self):
        root = self.image()
        directory = root / "usr/lib/locale/qt_QT.utf8"
        shutil.copytree("/usr/lib/locale/C.utf8", directory)
        ctype = directory / "LC_CTYPE"
        data = bytearray(ctype.read_bytes())
        width, name = struct.unpack_from("<II", data, 8 + 13 * 4)
        for codeset, actual, expected in ((b"UTF-8", 4, 6), (b"CP932", 3, 2)):
            data[name:name + 6] = codeset + b"\0"
            for size in (actual, expected):
                with self.subTest(codeset=codeset, size=size):
                    struct.pack_into("<I", data, width, size)
                    ctype.write_bytes(data)
                    result = image_configuration(root, ["qt_QT.UTF-8"])
                    self.assertEqual(result["blocked"], size != expected, result)
                    self.assertEqual(result["locales"]["qt_QT.UTF-8"],
                                     "directory" if size == expected else "unsupported")

    def audit_image(self, root, expected, *args):
        # Distro files are controls for the audit, never candidate evidence.
        libc = next(line.split()[-1] for line in Path("/proc/self/maps").read_text().splitlines()
                    if line.endswith("/libc.so.6"))
        command = [sys.executable, "-B", str(Path(__file__).with_name("audit_abi_exports.py")),
                   "--frankenos-runtime", libc, "--consumer", "/usr/bin/locale", "--image-root", root, *args]
        run = subprocess.run(command, capture_output=True, timeout=15)
        self.assertEqual(run.returncode, expected, run.stderr)
        try:
            result = json.loads(run.stdout)
        except json.JSONDecodeError as error:
            self.fail(f"invalid audit response for {root}: {error}, stderr={run.stderr!r}")
        self.assertEqual(result["runtime_needed"], dynamic(read_library(Path(libc))[1], libc)[0])
        self.assertTrue(result["runtime_dynamic_imports"]["required"])
        self.assertFalse(result["consumers"][0]["blocked"])
        return result

    def test_direct_dns_requires_a_resolver_only_for_the_binding_program(self):
        # Keep the distribution ELF's version requirements and relocations.
        # Substitute a same-length undefined function in the dynamic strings.
        # This control is inspected offline and is never executed.
        app = Path("/usr/bin/locale")
        original = app.read_bytes()
        probe = self.work / "resolver"
        self.assertIn(b"nl_langinfo\0", original)
        probe.write_bytes(original.replace(b"nl_langinfo\0", b"__res_query\0"))
        supplied = "nameserver 192.0.2.53\n"
        outside = self.image()
        (outside / "etc/resolv.conf").symlink_to("/etc/resolv.conf")
        for root, error in ((self.image(), "missing image file"),
                            (self.image(resolver="# empty\n"), "no explicit nameserver"),
                            (self.image(resolver="nameserver invalid\n"), "invalid nameserver"),
                            (self.image(resolver="nameserver 2001:db8::53%lo\n"), "invalid nameserver scope"),
                            (outside, "resolves outside image"), (self.image(resolver=supplied), None)):
            with self.subTest(error=error):
                result = self.audit_image(root, 3 if error else 0, "--consumer", probe)
                self.assertFalse(result["image"]["blocked"])
                self.assertEqual(result["blocked"], bool(error))
                scopes = {Path(row["root"]): row for row in result["startup_scopes"]}
                self.assertFalse(scopes[app]["blocked"])
                self.assertEqual(scopes[probe]["blocked"], bool(error))
                if error:
                    blocker, = scopes[probe]["blockers"]
                    self.assertEqual(blocker["path"], str(probe))
                    reason = " ".join(blocker["companion_errors"])
                    self.assertIn("__res_query@GLIBC_", reason)
                    self.assertIn("etc/resolv.conf", reason)
                    self.assertIn(error, reason)
                else:
                    self.assertEqual(result["image"]["nameservers"], ["192.0.2.53"])
                    self.assertEqual(result["image"]["files_sha256"]["etc/resolv.conf"],
                                     hashlib.sha256(supplied.encode()).hexdigest())

    def test_rpc_file_limits_and_containment(self):
        # Preserve the versioned import and inspect the modified ELF offline.
        original = Path("/usr/bin/locale").read_bytes()
        probe = self.work / "rpc"
        self.assertIn(b"__errno_location\0", original)
        probe.write_bytes(original.replace(b"__errno_location\0", b"authdes_getucred\0"))
        limit = 16 * 1024 * 1024
        for case, problem in (("absent", "missing image file etc/netid"),
                              ("outside", "etc/netid resolves outside image"),
                              ("limit", None), ("oversize", "etc/netid exceeds 16777216 bytes")):
            with self.subTest(case=case):
                root = self.image("hosts: files\npublickey: files\n")
                (root / "etc/publickey").write_text("# wrong database\n")
                netid = root / "etc/netid"
                if case == "outside":
                    netid.symlink_to(self.work / "netid")
                elif case in ("limit", "oversize"):
                    with netid.open("xb") as stream:
                        stream.truncate(limit + int(case == "oversize"))
                report = self.audit_image(root, 3 if problem else 0, "--consumer", probe)
                self.assertFalse(report["image"]["blocked"])
                hashes = report["image"]["files_sha256"]
                self.assertEqual("etc/netid" in hashes, not problem)
                self.assertNotIn("etc/publickey", hashes)
                scopes = {Path(row["root"]): row for row in report["startup_scopes"]}
                self.assertFalse(scopes[Path("/usr/bin/locale")]["blocked"])
                self.assertEqual(scopes[probe]["blocked"], bool(problem))
                if problem:
                    blocker, = scopes[probe]["blockers"]
                    error, = blocker["companion_errors"]
                    self.assertIn("authdes_getucred@GLIBC_", error)
                    self.assertIn(problem, error)

    def test_netdb_files_of_unmodified_getent_are_scoped_and_hashed(self):
        app = Path("/usr/bin/getent")
        if not app.is_file():
            self.skipTest("requires GNU getent")
        databases = ("services", "protocols", "networks", "rpc", "ethers", "netgroup",
                     "passwd", "group", "shadow", "gshadow", "aliases")
        for case in ("missing", "complete", "outside", "shadow", "gshadow", "group"):
            with self.subTest(case=case):
                root = self.image()
                digests = {}
                if case != "missing":
                    for db in databases:
                        path = root / "etc" / db
                        if case == db or (case == "outside" and db == "services"):
                            path.symlink_to(self.work / f"other-image-{db}")
                            continue
                        data = f"# image {db}\n".encode()
                        path.write_bytes(data)
                        if db not in ("shadow", "gshadow"):
                            digests[f"etc/{db}"] = hashlib.sha256(data).hexdigest()
                result = self.audit_image(root, 0 if case == "complete" else 3, "--consumer", app)
                self.assertFalse(result["image"]["blocked"])
                hashes = result["image"]["files_sha256"]
                self.assertEqual({k: v for k, v in hashes.items() if k not in ("etc/nsswitch.conf", "etc/hosts")},
                                 digests)
                scopes = {Path(row["root"]): row for row in result["startup_scopes"]}
                self.assertFalse(scopes[Path("/usr/bin/locale")]["blocked"])
                self.assertEqual(scopes[app]["blocked"], case != "complete")
                if case != "complete":
                    blocker, = scopes[app]["blockers"]
                    self.assertEqual(blocker["path"], str(app))
                    errors = blocker["companion_errors"]
                    if case == "missing":
                        self.assertEqual({s.split(": ")[-1] for s in errors},
                                         {f"missing image file etc/{db}" for db in databases})
                    else:
                        db = "services" if case == "outside" else case
                        self.assertTrue(errors and all(s.endswith(f"etc/{db} resolves outside image") for s in errors))
                        if db == "group":
                            self.assertTrue(any("getgrouplist@" in s for s in errors))

    def test_configuration_alone_can_block_a_consumer(self):
        valid, archive = self.archive("qt_QT.utf8")
        broken = self.image()
        data = bytearray(archive.read_bytes())
        records, = struct.unpack_from("<I", data, 32)
        ctype, = struct.unpack_from("<I", data, records + 4)
        width, = struct.unpack_from("<I", data, ctype + 8 + 13 * 4)
        struct.pack_into("<I", data, ctype + width, 4)
        (broken / "usr/lib/locale/locale-archive").write_bytes(data)
        builtin = self.image()
        (builtin / "usr/lib/locale/locale-archive").write_bytes(b"bad")
        for root, expected in ((self.image(), 0), (self.image("hosts: remote"), 3),
                               (self.image("hosts: files\npasswd: files externalusers"), 3),
                               (valid, 0), (broken, 3), (builtin, 3)):
            args = ["--locale", "qt_QT.UTF-8"] if root in (valid, broken) else []
            result = self.audit_image(root, expected, *args)
            if root == broken:
                self.assertIn("MB_CUR_MAX 4", " ".join(result["image"]["errors"]))
            if root == builtin:
                self.assertIn("truncated locale archive", " ".join(result["image"]["errors"]))
                self.assertEqual(result["image"]["builtin_utf8_ctype"], "unsupported")
            self.assertEqual(result["image"]["blocked"], expected == 3)
            self.assertEqual(result["blocked"], expected == 3)
            scope, = result["startup_scopes"]
            self.assertEqual(scope["blocked"], expected == 3)
            self.assertEqual(scope["image_blocked"], expected == 3)
            self.assertEqual(scope["blockers"], [])


class AbiAudit(unittest.TestCase):
    def test_companion_imports_use_named_versions_and_calling_convention(self):
        arm = HEADER.replace("Advanced Micro Devices X86-64", "AArch64").replace(
            "  Class: ELF64", "  Class: ELF64\n  Data: 2's complement, little endian")
        symbol = "_ZGVnN2v_cos"
        provider = arm.replace("convert", symbol).replace("DEFAULT 1", "DEFAULT [VARIANT_PCS] 1")
        consumer = arm.partition("Version definition section")[0].replace(
            "WEAK DEFAULT UND imported@V2 (2)", f"GLOBAL DEFAULT [VARIANT_PCS] UND {symbol}@V1 (4)")
        consumer += """ 0x0000000000000001 (NEEDED) Shared library: [libmvec.so.1]
 0x0000000000000001 (NEEDED) Shared library: [libcrypt.so.1]
Version needs section '.gnu.version_r' contains 2 entries:
  000000: Version: 1  File: libcrypt.so.1  Cnt: 1
  0x0010:   Name: V1  Flags: none  Version: 3
  0x0020: Version: 1  File: libmvec.so.1  Cnt: 1
  0x0030:   Name: V1  Flags: none  Version: 4
"""
        target = identity(provider)
        vector = provider_abi(provider)
        plain = provider_abi(provider.replace("[VARIANT_PCS] ", ""))
        providers = {"libmvec.so.1": vector, "libcrypt.so.1": plain}
        self.assertEqual(companion_errors(consumer, target, providers), [])
        self.assertEqual(companion_errors(consumer, target, {"libmvec.so.1": vector}),
                         ["missing image provider libcrypt.so.1"])
        # A definition in the wrong DSO, even with the same version string,
        # cannot satisfy the version index assigned to libmvec.
        wrong = {"libmvec.so.1": plain, "libcrypt.so.1": vector}
        self.assertEqual(companion_errors(consumer, target, wrong),
                         [f"libmvec.so.1: missing or incompatible {symbol}@V1"])
        self.assertEqual(companion_errors(consumer.replace("V1 (4)", "V1 (3)"), target, wrong), [])
        self.assertEqual(companion_errors(consumer.replace("GLOBAL DEFAULT [VARIANT_PCS] UND",
                                                           "WEAK DEFAULT [VARIANT_PCS] UND"), target, wrong), [])
        no_version = {**providers, "libmvec.so.1": vector._replace(versions=set())}
        self.assertEqual(companion_errors(consumer, target, no_version),
                         ["libmvec.so.1: missing version V1"])
        self.assertEqual(companion_errors(consumer.replace("AArch64", "Advanced Micro Devices X86-64"),
                                          target, providers), ["consumer architecture differs from runtime"])
        self.assertEqual(companion_errors(consumer.replace("libcrypt.so.1", "libnss_remote.so.2"),
                                          target, providers), ["unsupported name service module libnss_remote.so.2"])
        self.assertTrue(linkage_changes(provider, provider.replace("[VARIANT_PCS] ", "")))
        for bad in (consumer.replace("Cnt: 1", "Cnt: 2"), consumer.replace("Version: 4", "Version: 3"),
                    consumer.replace("2 entries:", "3 entries:"), " 0x6ffffffe (VERNEED) 0x10"):
            with self.assertRaises(ValueError):
                version_needs(bad)
        with self.assertRaisesRegex(ValueError, "unattributed"):
            companion_errors(consumer.replace("V1 (4)", "V1 (6)"), target, providers)

        # An unversioned vector import binds only to a default definition,
        # still requiring the correct PCS. A GNU IFUNC can supply a function.
        unversioned = consumer.replace(f"{symbol}@V1 (4)", symbol)
        ifunc = provider_abi(provider.replace("FUNC GLOBAL", "IFUNC GLOBAL"))
        for candidate in (vector, ifunc):
            provided = {**providers, "libmvec.so.1": candidate}
            self.assertEqual(companion_errors(unversioned, target, provided), [])
            self.assertEqual(companion_errors(consumer, target, provided), [])
            # The named vector library passes on its own. If an earlier
            # dependency binds this name it must also use the variant PCS.
            for app in (consumer, unversioned):
                plan = LinkPlan(target, {}, [], provided)
                plan.check_imports(Path("app"), app)
                first, second = re.findall(r"^.*\(NEEDED\).*$", app, re.M)
                swapped = app.replace(first + "\n" + second, second + "\n" + first)
                self.assertEqual(companion_errors(swapped, target, provided), [])
                with self.assertRaisesRegex(ValueError, "libcrypt.so.1: incompatible .*" + symbol):
                    plan.check_imports(Path("app"), swapped)
        for candidate in (plain, provider_abi(provider.replace("@@V2", "@V2")),
                          provider_abi(provider.replace("FUNC GLOBAL", "OBJECT GLOBAL"))):
            provided = {**providers, "libmvec.so.1": candidate}
            self.assertEqual(companion_errors(unversioned, target, provided),
                             [f"libmvec.so.1: missing or incompatible {symbol}"])

    def test_unsupported_loader_requirements(self):
        ordinary = """ 0x0000000000000001 (NEEDED) Shared library: [libFILTER.so]
 0x000000000000000e (SONAME) Library soname: [GLOBAUDIT]
 0x000000006ffffffb (FLAGS_1) Flags: NOW NODELETE PIE
"""
        self.assertEqual(dynamic(ordinary, "app"), (["libFILTER.so"], ["GLOBAUDIT"]))
        rows = """ 0x000000006ffffefc (AUDIT) Audit library: []
 0x6ffffefb (DEPAUDIT) Dependency audit library: [libtrace.so]
 0x7ffffffd (AUXILIARY) Auxiliary library: [liboptional.so]
 0x7fffffff (FILTER) Filter library: [libreal.so]
 0x6ffffffb (FLAGS_1) Flags: NOW LOADFLTR GLOBAUDIT PIE WEAKFILTER
"""
        expected = ["DF_1_GLOBAUDIT", "DF_1_LOADFLTR", "DF_1_WEAKFILTER",
                    "DT_AUDIT", "DT_AUXILIARY", "DT_DEPAUDIT", "DT_FILTER"]
        self.assertEqual(unsupported_loader_requirements(ordinary + rows + rows), expected)
        for row in rows.splitlines():
            with self.subTest(row=row), self.assertRaisesRegex(ValueError, "app: unsupported ELF requirements"):
                dynamic(ordinary + row, "app")

    def test_nis_requirements_distinguish_weak_versioned_and_defined_symbols(self):
        strong = HEADER.replace("WEAK DEFAULT UND imported", "GLOBAL DEFAULT UND yp_master")
        for symbol, capability in (("yp_master", "yp_service"), ("__yp_check", "yp_private"),
                                   ("nis_lookup", "nisplus_service"), ("nis_addmember", "nisplus_service"),
                                   ("nis_read_obj", "nisplus_object"), ("__nisbind_connect", "nisplus_private"),
                                   ("readColdStartFile", "nis_cold_start"), ("xdr_ypreq_key", "nis_xdr")):
            with self.subTest(symbol=symbol):
                table = strong.replace("yp_master", symbol)
                status = "unverified" if capability == "nis_xdr" else "unavailable"
                item = {"symbol": symbol + "@V2", "capability": capability, "operational_status": status}
                self.assertEqual(nis_imports(table), [
                    {**item, "required": True}])
                self.assertEqual(nis_imports(table.replace("GLOBAL DEFAULT UND", "WEAK DEFAULT UND")), [
                    {**item, "required": False}])
        for local in ("getaddrinfo", "yperr_string", "ypbinderr_string", "ypprot_err", "xdr_string", "yp_master_copy",
                      "nis_domain_of", "nis_leaf_of_r", "nis_sperror", "nis_dir_cmp", "nis_lookup_copy"):
            self.assertEqual(nis_imports(strong.replace("yp_master", local)), [])
        self.assertEqual(nis_imports(HEADER.replace("convert", "yp_master")), [])
        for broken in ("", strong.replace("6 entries", "5 entries"), strong + strong,
                       strong.replace("1: 0000", "7: 0000")):
            with self.assertRaises(ValueError):
                nis_imports(broken)

    def test_nis_inventory_matches_provider_and_counts_names_once(self):
        root = Path(__file__).resolve().parents[1]
        source = (root / "crates/frankenlibc-abi/src/unistd_abi.rs").read_text()
        self.assertNotIn("xdr_stub!", source)
        wire = RESTRICTED_NIS["nis_xdr"]
        self.assertEqual(len(wire), 31)
        check_nis_xdr_dispatch(source, wire, set())
        with self.assertRaisesRegex(ValueError, "complete reviewed set"):
            check_nis_xdr_dispatch(source.replace("xdr_cback_data", "xdr_unrelated"), wire, set())
        for symbol in sorted(wire):
            with self.subTest(regressed=symbol), self.assertRaisesRegex(ValueError, "regressed to stubs: " + symbol):
                check_nis_xdr_dispatch(source, wire, {symbol})
        services = re.findall(r'^pub unsafe extern "C" fn (yp_\w+)\(', source, re.M)
        self.assertEqual(len(services), 11)
        self.assertEqual(set(services), RESTRICTED_NIS["yp_service"])
        # Public NIS+ name and error helpers work without a directory.
        local = {"nis_dir_cmp", "nis_domain_of", "nis_domain_of_r", "nis_leaf_of", "nis_leaf_of_r",
                 "nis_name_of", "nis_name_of_r", "nis_perror", "nis_sperrno", "nis_sperror", "nis_sperror_r"}
        public = set(re.findall(r'^pub unsafe extern "C" fn (nis_\w+)\(', source, re.M))
        services = RESTRICTED_NIS["nisplus_service"]
        objects = RESTRICTED_NIS["nisplus_object"]
        self.assertTrue(services.isdisjoint(objects))
        self.assertEqual(public - local, services | objects)
        self.assertEqual(len(RESTRICTED_NIS["nisplus_private"]), 17)
        actual = {Export("yp_bind", "V1"), Export("yp_bind", "V2", True), Export("yperr_string")}
        report = nis_coverage(actual, actual | {Export("yp_master")})
        self.assertEqual(report["nis_xdr"]["operational_status"], "unverified")
        self.assertEqual(report["nis_cold_start"]["operational_status"], "unavailable")
        self.assertEqual(report["yp_service"], {"expected": 2, "exported": 1, "reviewed": 11,
                                                "operational_status": "unavailable", "symbols": ["yp_bind"]})

    def test_yp_diagnostics_are_independent_of_live_service_coverage(self):
        helpers = {"yperr_string", "ypbinderr_string", "ypprot_err"}
        expected = {Export(name) for name in helpers | RESTRICTED_NIS["yp_service"]}
        actual = {Export("yperr_string", "V1"), Export("yperr_string", "V2", True),
                  Export("ypbinderr_string"), Export("yp_bind"), Export("yp_other")}
        report = nis_coverage(actual, expected)
        self.assertEqual(report["yp_diagnostics"], {
            "expected": 3, "exported": 2, "reviewed": 3, "operational_status": "local_only",
            "symbols": ["ypbinderr_string", "yperr_string"],
        })
        self.assertEqual(report["yp_service"]["symbols"], ["yp_bind"])
        self.assertEqual(report["yp_service"]["operational_status"], "unavailable")
        for missing in helpers:
            reduced = expected - {Export(missing)}
            coverage = nis_coverage(reduced, expected)
            self.assertEqual(coverage["yp_diagnostics"]["symbols"], sorted(helpers - {missing}))
            self.assertEqual(coverage["yp_service"], nis_coverage(expected, expected)["yp_service"])

    @unittest.skipUnless(os.uname().machine == "x86_64", "x86-64 libgcc symbol versions")
    def test_gcc_consumer_exercises_every_owned_helper_against_host(self):
        work = Path(tempfile.mkdtemp(prefix="gcc-runtime-"))
        source = Path(__file__).resolve().parents[1] / "tests/conformance/fixtures/unwind/gcc_runtime.c"
        binary = work / "host"
        env = {k: v for k, v in os.environ.items() if not k.startswith("LD_")}
        env["LC_ALL"] = "C"
        subprocess.run(["gcc", "-O2", "-fPIE", "-fno-builtin", "-Wall", "-Wextra", "-Werror",
                        str(source), "-lm", "-lgcc_s", "-o", str(binary)], check=True, env=env, timeout=30)
        imports = subprocess.check_output(["nm", "-D", "--undefined-only", str(binary)],
                                          env=env, text=True, timeout=30).split()
        # A compiler change that folds away an operation must not silently
        # remove that helper from the installed-library workload.
        required = {f"{key.name}@{key.version}" for key in compiler_exports("x86_64")}
        required.update({"__log_finite@GLIBC_2.15", "__pow_finite@GLIBC_2.15", "__sqrtf128_finite@GLIBC_2.26"})
        self.assertEqual(required.difference(imports), set())
        maps = work / "host.maps"
        result = subprocess.check_output([str(binary), str(maps)], env=env, text=True, timeout=30)
        self.assertIn("uint128=divmod", result)
        self.assertIn("libgcc_s.so.1", maps.read_text())

    @unittest.skipUnless(os.uname().machine == "x86_64", "x86-64 replacement linker")
    def test_real_link_keeps_unmapped_exports_and_assigns_versions_once(self):
        work = Path(tempfile.mkdtemp(prefix="abi-versions-"))
        visibility = work / "list"
        visibility.write_text("""{
          global:
            malloc; free; printf; pthread_join; memcpy; __libc_single_threaded; extra; __log_finite; cfgetispeed;
          local: *;
        };
        """)
        # Minimal ELF input to the real linker, including one hidden symbol.
        source = """
        unsigned char __libc_single_threaded = 1;
        int extra, internal;
        double __log_finite(double arg) { return arg; }
        static __attribute__((used)) unsigned legacy(const unsigned *p) { return *p >> 16; }
        unsigned cfgetispeed(const unsigned *p) { return *p; }
        __asm__(".globl old_cfgetispeed_compat\\n"
                ".set old_cfgetispeed_compat, legacy\\n"
                ".symver old_cfgetispeed_compat, cfgetispeed@GLIBC_2.2.5, remove");
        __asm__(".globl malloc, free, printf, pthread_join, memcpy\\n"
                ".type malloc,@function\\n malloc: ret\\n"
                ".type free,@function\\n free: ret\\n"
                ".type printf,@function\\n printf: ret\\n"
                ".type pthread_join,@function\\n pthread_join: ret\\n"
                ".type memcpy,@function\\n memcpy: ret\\n");
        """
        def link(script, binary):
            subprocess.run(
                [str(Path(__file__).with_name("link_replacement.py").resolve()), "-shared", "-nostdlib", "-fPIC",
                 f"-Wl,--version-script={script}", "-Wl,--no-undefined-version",
                 f"-Wl,--version-script={MAP}", "-Wl,--undefined-version", "-x", "c", "-", "-o", str(binary)],
                text=True, input=source, check=True, timeout=30,
            )
            return subprocess.check_output(["readelf", "-Whd", "--dyn-syms", "--version-info", str(binary)],
                                           text=True, env={**os.environ, "LC_ALL": "C"}, timeout=30)

        table = link(visibility, work / "probe.so")
        # A compiler export list leaking a helper must fail even when the
        # public definitions survive unchanged in the second linked file.
        leaked = work / "leaked-list"
        leaked.write_text(visibility.read_text().replace("extra;", "extra; internal;"))
        with_helper = link(leaked, work / "leaked.so")
        self.assertEqual(linkage_changes(table, with_helper), ["added internal OBJECT GLOBAL DEFAULT"])
        self.assertEqual(linkage_changes(with_helper, table), ["lost internal OBJECT GLOBAL DEFAULT"])
        addresses = {}
        _, actual, nodes = parse_elf(table, addresses=addresses)
        current = Export("pthread_join", "GLIBC_2.34", True)
        compat = Export("pthread_join", "GLIBC_2.2.5")
        single = Export("__libc_single_threaded", "GLIBC_2.32", True, "OBJECT")
        expected = {key: {} for key in (current, single, Export("memcpy", "GLIBC_2.14", True),
                                         Export("extra", kind="OBJECT"))}
        expected.update({Export(name, "GLIBC_2.2.5", True): {} for name in ("printf", "malloc", "free")})
        expected[compat] = {"alias_of": current.version}
        expected[Export("cfgetispeed", "GLIBC_2.42", True)] = {}
        expected[Export("cfgetispeed", "GLIBC_2.2.5")] = {"distinct_from": "GLIBC_2.42"}
        expected[Export("__log_finite", "GLIBC_2.15")] = {}
        self.assertEqual(compare(actual, nodes, expected, addresses=addresses), [])
        self.assertEqual(addresses[current], addresses[compat])
        self.assertEqual(actual[single], 1)
        addresses[compat] += 1
        self.assertIn("wrong alias address", compare(actual, nodes, expected, addresses=addresses)[0])
        actual[single] = 0
        self.assertEqual(len(compare(actual, nodes, expected, addresses=addresses)), 2)

    def test_version_partition_rejects_bad_rustc_list_and_unknown_node(self):
        reference = read_reference()
        text = MAP.read_text()
        script = "{ global: malloc; free; printf; local: *; }"
        self.assertEqual(partition(script, text, reference), partition(script + ";", text, reference))
        for invalid in ("", "{ global: malloc; local: *; };", "{ global: free; malloc; printf; *; local: *; };"):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                partition(invalid, text, reference)
        reference["defaults"]["GLIBC_9.9"] = ["printf"]
        with self.assertRaisesRegex(ValueError, "unrecognized version nodes"):
            partition("{ global: malloc; free; printf; local: *; };", text, reference)

    def test_arm_entry_requires_one_complete_aligned_instruction(self):
        headers = ("Machine: AArch64\nEntry point address: {entry}\n"
                   " LOAD 0x0 0x1000 0x1000 0x0a 0x14 R E 0x1000\n"
                   " LOAD 0x20 0x2000 0x2000 0x10 0x10 RW 0x1000\n")
        for entry in ("0x1000", "0x1004"):
            self.assertTrue(executable_entry(headers.format(entry=entry)))
        for entry in ("0x0", "0xffc", "0x1001", "0x1008", "0x100c", "0x2000"):
            self.assertFalse(executable_entry(headers.format(entry=entry)), entry)

    @unittest.skipUnless(shutil.which("aarch64-linux-gnu-gcc"), "AArch64 cross compiler")
    def test_interpreter_must_be_an_executable_freestanding_loader(self):
        work = Path(tempfile.mkdtemp(prefix="abi-loader-"))
        loader = work / "ld-frankenlibc.so"
        for path, entry, name, reason in (
            (loader, "_start", loader.name, None),
            (work / "no-entry.so", "0", loader.name, "entry"),
            (work / "data.so", "guard", loader.name, "entry"),
            (work / "other.so", "_start", "other.so", "SONAME"),
        ):
            subprocess.run(["aarch64-linux-gnu-gcc", "-nostdlib", "-shared", "-fPIC",
                            f"-Wl,-e,{entry},-soname,{name}", "-x", "c", "-", "-o", path],
                           text=True, input="int guard = 1; void _start(void) {}", check=True, timeout=30)
            if reason:
                with self.subTest(path=path), self.assertRaisesRegex(ValueError, reason):
                    check_arm_loader(["readelf"], path)
            else:
                check_arm_loader(["readelf"], path)
        # A symlinked output must not replace any input, even on a failed link.
        original = loader.read_bytes()
        alias = work / "output"
        alias.symlink_to(loader)
        result = subprocess.run(["python3", str(Path(__file__).with_name("link_standalone.py")),
                                 "--interpreter", loader, "--libc", work / "other.so", "-o", alias,
                                 "--", "tests/integration/fixture_ctype.c"],
                                check=False, capture_output=True, text=True, timeout=30)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("output aliases a link input", result.stderr)
        self.assertTrue(alias.is_symlink())
        self.assertEqual(original, loader.read_bytes())

    @unittest.skipUnless(all(shutil.which(tool) for tool in (
        "aarch64-linux-gnu-gcc", "aarch64-linux-gnu-ar", "ld.lld",
    )), "AArch64 cross linker")
    def test_arm_hidden_builtin_cannot_hide_the_strong_definition(self):
        work = Path(tempfile.mkdtemp(prefix="abi-arm-"))
        cc = "aarch64-linux-gnu-gcc"
        obj = work / "frankenlibc_abi.test.rcgu.o"
        weak = work / "fallback.o"
        archive = work / "libcompiler_builtins-abc123.rlib"
        visibility, named = work / "list", work / "libc_aarch64.map"
        visibility.write_text("{ global: malloc; free; printf; sqrt; pthread_join; __log_finite;"
                              " __stack_chk_guard; optind; cfgetispeed; local: *; };")
        named.write_bytes(MAP.read_bytes())
        # A second function pulls the weak definition into the link. LLD then
        # applies its hidden visibility to the strong definition as well.
        for path, source in (
            (obj, """
                extern double adjust(double);
                unsigned long __stack_chk_guard;
                int optind;
                __attribute__((constructor)) static void init(void) {
                    __stack_chk_guard = 0x123400;
                    optind = 4;
                }
                double sqrt(double x) { return adjust(__builtin_sqrt(x)); }
                int pthread_join(unsigned long thread, void **out) { return 0; }
                double __log_finite(double x) { return x; }
                static __attribute__((used)) unsigned legacy(const unsigned *p) { return *p >> 16; }
                unsigned cfgetispeed(const unsigned *p) { return *p; }
                __asm__(".globl old_cfgetispeed_compat\\n"
                        ".set old_cfgetispeed_compat, legacy\\n"
                        ".symver old_cfgetispeed_compat, cfgetispeed@GLIBC_2.17, remove");
            """),
            (weak, """
                __attribute__((visibility("hidden"))) double adjust(double x) { return x; }
                __attribute__((weak,visibility("hidden"))) double sqrt(double x) { return -1; }
                __attribute__((weak,visibility("hidden"))) double floor(double x) { return -2; }
            """),
        ):
            subprocess.run([cc, "-O2", "-fPIC", "-fno-builtin", "-fno-math-errno", "-x", "c",
                            "-c", "-", "-o", path], input=source, text=True, check=True, timeout=30)
        subprocess.run(["aarch64-linux-gnu-ar", "crs", archive, weak], check=True, timeout=30)
        original = archive.read_bytes()
        binary = work / "probe.so"
        flags = ["-nostdlib", "-shared", "-Wl,-Bsymbolic-functions", obj, archive, f"-Wl,--version-script={visibility}",
                 f"-Wl,--version-script={named}", "-Wl,--undefined-version"]

        def symbols(path):
            output = subprocess.check_output(["readelf", "-Wh", "--dyn-syms", "--version-info", path],
                                             text=True, env={**os.environ, "LC_ALL": "C"}, timeout=30)
            addresses = {}
            arch, table, _ = parse_elf(output, addresses=addresses)
            self.assertEqual(arch, "aarch64")
            return table, addresses

        old = work / "unpartitioned.so"
        subprocess.run([cc, "-fuse-ld=lld", *flags, "-o", old], check=True, timeout=30, capture_output=True)
        self.assertNotIn("sqrt", {key.name for key in symbols(old)[0]})
        driver = Path(__file__).with_name("link_replacement.py").resolve()
        self.assertIn(Path(arm_objcopy()).name, {"rust-objcopy", "llvm-objcopy"})
        subprocess.run([driver, "--frankenlibc-aarch64", *flags, "-o", binary], check=True, timeout=30)
        self.assertEqual(original, archive.read_bytes())
        actual, addresses = symbols(binary)
        join, old_join = Export("pthread_join", "GLIBC_2.34", True), Export("pthread_join", "GLIBC_2.17")
        speed = Export("cfgetispeed", "GLIBC_2.42", True)
        old_speed = Export("cfgetispeed", "GLIBC_2.17")
        self.assertEqual(set(actual), {Export("sqrt", "GLIBC_2.17", True),
                                       Export("__stack_chk_guard", "GLIBC_2.17", True, "OBJECT"),
                                       Export("optind", "GLIBC_2.17", True, "OBJECT"),
                                       Export("__log_finite", "GLIBC_2.17"), join, old_join, speed, old_speed})
        self.assertNotEqual(addresses[speed], addresses[old_speed])
        self.assertEqual(addresses[join], addresses[old_join])
        old_relocations = subprocess.check_output(["readelf", "-Wrd", old], text=True, timeout=30)
        self.assertTrue(arm_binding_errors(old_relocations))
        relocations = subprocess.check_output(["readelf", "-Wrd", binary], text=True, timeout=30)
        self.assertEqual(arm_binding_errors(relocations), [])
        self.assertTrue(arm_binding_errors("0x1e (FLAGS) SYMBOLIC BIND_NOW"))
        self.assertIn("optind", relocations)
        # rustc uses -nodefaultlibs and prefixes the object stem for an
        # explicit -o. Keep GCC's DSO lifetime support even on a compiler-only
        # sysroot, without pulling glibc's crti.o and crtn.o into the DSO.
        renamed = work / "replacement.frankenlibc_abi.123-cgu.0.rcgu.o"
        shutil.copyfile(obj, renamed)
        release = work / "replacement.so"
        release_flags = [renamed if arg == obj else arg for arg in flags[1:]]
        subprocess.run([driver, "--frankenlibc-aarch64", "-nodefaultlibs", *release_flags,
                        "-o", release], check=True, timeout=30)
        self.assertEqual(original, archive.read_bytes())
        self.assertEqual(symbols(release)[0], actual)
        _, table = read_library(release)
        self.assertEqual(arm_binding_errors(table), [])
        self.assertRegex(table, r"(?m)\bOBJECT\s+LOCAL\s+\w+\s+\d+\s+__dso_handle$")
        self.assertRegex(table, r"R_AARCH64_GLOB_DAT\s+\w+\s+optind@")
        for marker in ("(INIT_ARRAY)", "(FINI_ARRAY)", "__FRAME_END__"):
            self.assertIn(marker, table)
        for marker in ("(NEEDED)", "(INIT)", "(FINI)", "__gmon_start__"):
            self.assertNotIn(marker, table)
        sysroot = Path("/usr/aarch64-linux-gnu")
        if shutil.which("qemu-aarch64") and (sysroot / "lib/ld-linux-aarch64.so.1").is_file():
            consumer = work / "consumer"
            subprocess.run([cc, "-x", "c", "-", "-ldl", "-o", consumer], text=True, check=True,
                           timeout=30, input="""
                #define _GNU_SOURCE
                #include <dlfcn.h>
                #include <unistd.h>
                int main(int argc, char **argv) {
                    optind = 1;
                    void *lib = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
                    if (!lib) return 1;
                    unsigned long *guard = dlvsym(lib, "__stack_chk_guard", "GLIBC_2.17");
                    if (!guard || *guard != 0x123400 || optind != 4) return 3;
                    double (*root)(double) = dlvsym(lib, "sqrt", "GLIBC_2.17");
                    if (!root || root(81.0) != 9.0) return 2;
                    return dlsym(lib, "sqrt") != (void *)root;
                }
            """)
            for candidate in (binary, release):
                subprocess.run(["qemu-aarch64", "-L", sysroot, consumer, candidate], check=True, timeout=30)

    def test_dynamic_definitions_and_aliases(self):
        arch, actual, nodes = parse_elf(HEADER)
        self.assertEqual(arch, "x86_64")
        self.assertEqual(nodes, {"V1", "V2"})
        self.assertEqual(actual, {
            Export("convert", "V1"): 8, Export("convert", "V2", True): 9,
            Export("errno", kind="TLS"): 4,
        })
        expected = {key: {} for key in actual}
        self.assertEqual(compare(actual, nodes, expected), [])
        self.assertTrue(compare(actual, {"V1"}, expected))
        self.assertTrue(compare(actual, nodes, {key: {} for key in actual if key.version != "V1"}))

    def test_equal_counts_cannot_mask_identity_drift(self):
        key = Export("convert", "V2", True)
        for field, value in (("name", "_thread_db_unknown"), ("version", "V1"),
                             ("default", False), ("kind", "OBJECT"),
                             ("binding", "WEAK"), ("visibility", "PROTECTED")):
            with self.subTest(field=field):
                actual = {key._replace(**{field: value}): 8}
                errors = compare(actual, {"V1", "V2"}, {key: {}})
                self.assertIn(f"missing {key.label()}", errors)
                self.assertTrue(any(error.startswith("unexpected ") for error in errors))

    def test_compare_release_linkage_ignores_code_layout_but_detects_abi_changes(self):
        baseline = HEADER.replace("Cnt: 1 Name: V2", "Cnt: 2 Name: V2\n  0x14: Parent 1: V1")
        baseline += "  0x01 (NEEDED) Shared library: [libc.so.6]\n"
        changed_layout = baseline.replace("1000 8 FUNC", "8040 24 FUNC").replace("Index: 2", "Index: 20")
        self.assertEqual(linkage_changes(baseline, changed_layout), [])
        for before, after, needle in (
            ("convert@V1", "helper", "added helper"),
            ("convert@@V2", "convert@V2", "lost convert@@V2"),
            ("GLOBAL DEFAULT 1", "WEAK PROTECTED 1", "WEAK PROTECTED"),
            ("4 TLS", "8 TLS", "size of errno"),
            ("Parent 1: V1", "Parent 1: BASELINE", "lost VERDEF V2 none V1"),
            ("Flags: none", "Flags: WEAK", "added VERDEF V1 WEAK"),
            ("libc.so.6", "libm.so.6", "DT_NEEDED changed"),
            ("WEAK DEFAULT UND imported", "GLOBAL DEFAULT UND imported", "added required import imported@V2"),
            ("imported@V2", "imported@V1", "added weak import imported@V1"),
        ):
            with self.subTest(change=after):
                changes = linkage_changes(baseline, changed_layout.replace(before, after))
                self.assertIn(needle, "\n".join(changes))
        with self.assertRaisesRegex(ValueError, "architectures"):
            linkage_changes(baseline, baseline.replace("Advanced Micro Devices X86-64", "AArch64"))
        with self.assertRaisesRegex(ValueError, "version definition"):
            linkage_changes(baseline, baseline.replace("Parent 1: V1", ""))

    def test_duplicate_truncated_and_malformed_rows_fail(self):
        for text in (HEADER.replace("convert@V1", "convert@@V2"),
                     HEADER.replace("6 entries", "7 entries"),
                     HEADER.replace("convert@V1", "convert@@@V1")):
            with self.assertRaises(ValueError):
                parse_elf(text)

    def test_alias_drift_does_not_double_count_names(self):
        actual = {Export("convert"), Export("helper")}
        expected = {Export("convert", "V1"), Export("convert", "V2", True), Export("sqrt")}
        self.assertEqual(name_drift(actual, expected), {
            "unexpected": ["helper"], "missing": ["sqrt"], "changed": ["convert"],
        })

    def test_hidden_function_is_diagnostic_only(self):
        text = HEADER + """
Symbol table '.symtab' contains 3 entries:
 Num: Value Size Type Bind Vis Ndx Name
   0: 0000 0 NOTYPE LOCAL DEFAULT UND
   1: 1000 8 FUNC LOCAL HIDDEN 14 sqrt
   2: 0000 0 FUNC GLOBAL DEFAULT UND fabs
"""
        _, actual, _ = parse_elf(text)
        drift = name_drift(set(actual), {Export("sqrt"), Export("fabs")})
        self.assertEqual(drift["missing"], ["fabs", "sqrt"])
        self.assertEqual(non_exported_definitions(text, drift["missing"]), {
            "sqrt": [{"kind": "FUNC", "binding": "LOCAL", "visibility": "HIDDEN", "section": "14"}],
        })
        self.assertFalse(non_exported_definitions(HEADER, drift["missing"]))

    def test_unknown_abi_environment_key_is_reported(self):
        key = "FRANKENLIBC_UNDOCUMENTED_PROBE"
        site = {"path": "crates/frankenlibc-abi/src/example.rs", "line": 23,
                "operation": "read", "snippet": f'const KEY_EQ: &[u8] = b"{key}=";'}
        result = build_inventory({key: [site]})
        self.assertEqual([row["env_key"] for row in result["unknown_or_ambiguous"]], [key])

    def test_startup_loader_reads_are_in_the_runtime_inventory(self):
        source = "tools/ld_frankenlibc/src"
        self.assertIn(source, SCAN_ROOTS)
        sites = scan_sources(Path(__file__).resolve().parents[1], (source,))
        active = "FRANKENLIBC_CLOSURE_REEXEC_ACTIVE"
        rows = abi_environment(build_inventory(sites))[active]["accesses"]
        self.assertTrue(any(r["operation"] == "read" and "env_value(" in r["snippet"] for r in rows))
        self.assertTrue(any(r["operation"] == "write" and "=1" in r["snippet"] for r in rows))
        key = "FRANKENLIBC_UNREVIEWED_LOADER_KEY"
        site = {"path": f"{source}/lib.rs", "line": 7, "operation": "read",
                "snippet": f'env_value(envp, b"{key}=")'}
        result = build_inventory({key: [site]})
        self.assertEqual([row["env_key"] for row in result["unknown_or_ambiguous"]], [key])

    def test_inventory_must_describe_the_reviewed_inputs(self):
        reality = {"source_commit": "a" * 40, "generated_at_utc": "2026-01-01T00:00:00Z"}
        matrix = {**reality, "symbols": [{"symbol": "printf"}]}
        contracts = [{"symbol": "mallopt", "source_line": 13440, "semantic_class": "compat_noop"}]
        surface = {
            "source_tree_sha256": "b" * 64, "version_script_sha256": "c" * 64,
            "support_rows_sha256": hashlib.sha256(json.dumps(matrix["symbols"]).encode()).hexdigest(),
            "contract_rows_sha256": hashlib.sha256(json.dumps(contracts, sort_keys=True).encode()).hexdigest(),
        }
        site = {"path": "crates/frankenlibc-abi/src/test.rs", "line": 7, "operation": "read"}
        row = {"env_key": "KEY", "accesses": [site], "metadata": {"default_value": "strict"}}
        live = {"inventory": [row], "unknown_or_ambiguous": []}

        def issues(*, reviewed=matrix, semantic=surface, entries=contracts, recorded=live):
            inventory = {"export_surface": semantic, "entries": entries}
            return inventory_errors(reviewed, reality, inventory, recorded, live, "b" * 64, "c" * 64)

        self.assertEqual(issues(), [])
        self.assertIn("source_commit", issues(reviewed={**matrix, "source_commit": "d" * 40})[0])
        for field in surface:
            with self.subTest(field=field):
                self.assertEqual(issues(semantic={**surface, field: "e" * 64}),
                                 [f"stale semantic inventory {field}"])
        for change in ({"source_line": 13503}, {"semantic_class": "full_semantics"}):
            with self.subTest(change=change):
                self.assertEqual(issues(entries=[{**contracts[0], **change}]),
                                 ["stale semantic inventory contract_rows_sha256"])
        for rows in ([], [{**row, "metadata": {"default_value": "hardened"}}],
                     [{**row, "accesses": [{**site, "line": 8}]}]):
            self.assertEqual(issues(recorded={"inventory": rows}),
                             ["stale ABI environment inventory for KEY"])
        tooling = {**site, "path": "scripts/tool.sh"}
        self.assertEqual(issues(recorded={"inventory": [{**row, "accesses": [tooling, site]}]}), [])

    def test_termios_baseline_and_numeric_consumers(self):
        arch = os.uname().machine
        if arch not in {"x86_64", "aarch64"}:
            self.skipTest("requires a supported glibc ABI")
        # Older glibc installations cannot supply the numeric ABI. They can
        # still run the replacement checks, which link with -nostdlib.
        glibc = os.confstr("CS_GNU_LIBC_VERSION")
        if not glibc or tuple(map(int, glibc.split()[-1].split("."))) < (2, 42):
            self.skipTest("GNU reference requires glibc 2.42")
        source = MAP.parents[3] / "tests/integration/fixture_termios_versions.c"
        binary = Path(tempfile.mkdtemp(prefix="abi-termios-")) / "termios"
        subprocess.run(["cc", "-O2", "-fno-builtin", "-Wall", "-Wextra", "-Werror", source, "-o", binary],
                       check=True, timeout=30)
        expected = verify_termios_imports(binary, arch)
        env = {k: v for k, v in os.environ.items() if k not in {"LD_PRELOAD", "LD_AUDIT", "LD_LIBRARY_PATH"}}
        self.assertEqual(subprocess.check_output([binary], text=True, timeout=30, env=env), expected)
        with self.assertRaisesRegex(ValueError, "missing termios imports"):
            verify_termios_imports(binary, "aarch64" if arch == "x86_64" else "x86_64")

    def assert_distinct_versions(self, profile, old, new):
        self.assertEqual({k for k in profile if k.name == old.name}, {old, new})
        pair = {old: profile[old], new: profile[new]}
        actual = {old: 16, new: 16}
        nodes = {old.version, new.version}
        self.assertEqual(compare(actual, nodes, pair, addresses={old: 1, new: 2}), [])
        for bad in (None, {old: 1}, {new: 1}, {old: 1, new: 1}):
            errors = compare(actual, nodes, pair, addresses=bad)
            self.assertEqual(errors, [f"missing distinct implementation for {old.label()}"])

    def test_profile_boundaries(self):
        for arch in ("x86_64", "aarch64"):
            interpose, _ = expected_exports(arch, "interpose")
            replace, context = expected_exports(arch, "standalone-replace")
            for profile in (interpose, replace):
                unavailable = {key.name for key, data in profile.items()
                               if data.get("operational_status") == "unavailable"}
                unverified = {key.name for key, data in profile.items()
                              if data.get("operational_status") == "unverified"}
                diagnostics = {key.name for key, data in profile.items()
                               if data.get("capability") == "yp_diagnostics"
                               and data.get("operational_status") == "local_only"}
                self.assertEqual(diagnostics, {"yperr_string", "ypbinderr_string", "ypprot_err"})
                self.assertEqual({key.name for key in profile if key.name.startswith("yp")},
                                 RESTRICTED_NIS["yp_service"] | diagnostics)
                self.assertEqual(unverified, RESTRICTED_NIS["nis_xdr"])
                self.assertEqual(unavailable, set().union(*RESTRICTED_NIS.values()) - unverified)
            self.assertIn("FRANKENLIBC_CLOSURE_REEXEC_ACTIVE",
                          context["abi_environment_references"]["tools/ld_frankenlibc/src/lib.rs"])
            for name in ("spawn_valid_fd", "wcsstr_fused", "fd_decimal_into", "x2y2m1_f128"):
                self.assertNotIn(Export(name), interpose)
            for name in ("wcsstr", "freopen", "posix_spawn_file_actions_addclose"):
                self.assertIn(Export(name), interpose)
            self.assertIn(Export("_Unwind_GetIPInfo", "GCC_4.2.0", True), replace)
            baseline = "GLIBC_2.2.5" if arch == "x86_64" else "GLIBC_2.17"
            for name in ("cfgetispeed", "cfgetospeed", "cfsetispeed", "cfsetospeed", "cfsetspeed"):
                old, new = Export(name, baseline), Export(name, "GLIBC_2.42", True)
                for profile in (replace, interpose):
                    self.assert_distinct_versions(profile, old, new)
            errno_node = "GLIBC_2.2.5" if arch == "x86_64" else "GLIBC_PRIVATE"
            self.assertIn(Export("errno", errno_node, True, "TLS"), replace)
            self.assertFalse(any(key.name in {"errno", "__tls_get_addr", "_Unwind_GetIPInfo"}
                                 for key in interpose))
            key = Export("_thread_db___nptl_nthreads", kind="OBJECT")
            self.assertTrue(compare({key: 4}, set(), {key: interpose[key]}))
            self.assertEqual(compare({key: 8}, set(), {key: interpose[key]}), [])
            if arch == "x86_64":
                self.assertIn(Export("memcpy", "GLIBC_2.14", True), replace)
                self.assertIn(Export("pthread_join", "GLIBC_2.34", True), replace)
                self.assertEqual(replace[Export("pthread_join", "GLIBC_2.2.5")]["alias_of"], "GLIBC_2.34")
                self.assertIn(Export("__libc_single_threaded", "GLIBC_2.32", True, "OBJECT"), replace)
                self.assertNotIn(Export("pthread_cond_init", "GLIBC_2.2.5"), replace)
                self.assertIn(Export("pthread_cond_init", "GLIBC_2.3.2", True), replace)
                self.assertIn(Export("memcpy"), interpose)
                for version, suffixes in (("2.25", ("", "f", "l")), ("2.26", ("f128",)),
                                          ("2.27", ("f32", "f64", "f32x", "f64x"))):
                    for suffix in suffixes:
                        for stem in ("fromfp", "fromfpx", "ufromfp", "ufromfpx"):
                            name = stem + suffix
                            old, new = Export(name, "GLIBC_" + version), Export(name, "GLIBC_2.43", True)
                            for profile in (interpose, replace):
                                self.assert_distinct_versions(profile, old, new)
                self.assertIn(Export("__eqtf2", "GCC_4.3.0", True), replace)
                for name in ("__umodti3", "__addtf3", "__subtf3", "__multf3", "__divtf3",
                             "__fixunstfdi", "__floatunditf"):
                    version = "GCC_3.0" if name == "__umodti3" else "GCC_4.3.0"
                    self.assertEqual([k for k in replace if k.name == name], [Export(name, version, True)])
                    self.assertFalse(any(k.name == name for k in interpose))
                for name in ("__netf2", "__lttf2", "__gttf2"):
                    self.assertIn(Export(name, "GCC_4.3.0", True), replace)
                    self.assertEqual(replace[Export(name, "GCC_3.0")]["alias_of"], "GCC_4.3.0")
                    self.assertNotIn(Export(name, "GCC_4.3.0", True), interpose)
                for name, node in (("__log_finite", "GLIBC_2.15"), ("__sqrtf128_finite", "GLIBC_2.26"),
                                   ("xdr_u_quad_t", "GLIBC_2.3.4"), ("pthread_mutex_consistent_np", "GLIBC_2.4")):
                    self.assertEqual([k for k in replace if k.name == name], [Export(name, node)])
                    self.assertIn(Export(name), interpose)
            else:
                for name in ("sqrt", "malloc", "__tls_get_addr", "__longjmp_chk"):
                    self.assertIn(Export(name, "GLIBC_2.17", True), replace)
                self.assertIn(Export("sqrtf128", "GLIBC_2.27", True), replace)
                self.assertIn(Export("fmaximum_num", "GLIBC_2.35", True), replace)
                self.assertIn(Export("__log_finite", "GLIBC_2.17"), replace)
                self.assertEqual(replace[Export("pthread_join", "GLIBC_2.17")]["alias_of"], "GLIBC_2.34")
                self.assertFalse(any(key.version == "GLIBC_2.2.5" for key in replace))
                self.assertIn(Export("fromfpf128"), interpose)
                self.assertIn(Export("__eqtf2", "GCC_3.0"), replace)
                self.assertIn(Export("__addtf3", "GCC_3.0"), replace)
                self.assertIn(Export("__extendsftf2", "GCC_3.0"), replace)
                self.assertIn(Export("__extenddftf2", "GCC_3.0"), replace)
                self.assertIn(Export("__floatunditf", "GCC_4.2.0"), replace)
                self.assertIn(Export("__unordtf2", "GCC_4.5.0"), replace)

    def test_attribute_cannot_cross_function_body(self):
        lines = [
            "#[cfg_attr(", "    not(debug_assertions),", "    unsafe(no_mangle)", ")]",
            "/// Helper", "unsafe fn helper() {}", "#[inline] // no_mangle belongs above",
            'pub extern "C-unwind" fn api() {}',
        ]
        self.assertTrue(exports(lines, 5))
        self.assertFalse(exports(lines, 7))
        self.assertFalse(exports(['#[doc = "no_mangle"]', 'fn helper() {}'], 1))

    def test_allocator_disassembly_separates_resolver_calls_from_other_tls(self):
        labels, errors = allocator_tls_references("""
0000 <malloc@plt>:
   0: jmp   10 <__tls_get_addr@plt>
0010 <std::thread::current::current>:
  10: data16 data16 rex.W call 40 <__tls_get_addr@plt>
0020 <frankenlibc_abi::malloc_abi::free_slow>:
  20: bl    40 <__tls_get_addr>
0030 <frankenlibc_membrane::arena::allocate>:
  30: jmp   40 <__tls_get_addr@plt>
0040 <free@@GLIBC_2.17>:
  40: call *0x12(%rip) # 50 <__tls_get_addr@GLIBC_2.3>
0050 <__libc_malloc.cold>:
  50: call  40 <__tls_get_addr@plt>
0060 <calloc>:
  60: call  40 <__tls_get_addr_slow>
""".splitlines())
        self.assertEqual(labels, ["calloc", "frankenlibc_membrane", "free", "malloc", "malloc_abi"])
        self.assertEqual(errors, ["__libc_malloc.cold", "frankenlibc_abi::malloc_abi::free_slow",
                                  "frankenlibc_membrane::arena::allocate", "free@@GLIBC_2.17"])

    def test_release_elf_needs_target_relocations_and_complete_headers(self):
        table = HEADER + """
  TLS       0x00 0x00 0x00 0x00 0x80 R    0x8
  GNU_RELRO 0x10 0x10 0x10 0x10 0x40 R    0x1
  GNU_STACK 0x00 0x00 0x00 0x00 0x00 RW   0x10
 0x000000006ffffffb (FLAGS_1)           Flags: NOW
00000000001ff8 000000000407 R_AARCH64_TLSDESC 0
"""
        facts = release_elf_evidence(table, "aarch64", [])
        self.assertEqual(facts["descriptor_count"], 1)
        self.assertEqual(facts["tls_bytes"], 128)
        self.assertEqual(facts["relro_bytes"], 64)
        self.assertEqual(release_elf_errors(facts, "aarch64", "standalone-replace"),
                         ["incomplete allocator and membrane disassembly"])
        for before, after, key in (
            ("R_AARCH64_TLSDESC", "R_X86_64_TLSDESC", "descriptor_count"),
            ("R_AARCH64_TLSDESC", "R_AARCH64_TLSDESC_CALL", "descriptor_count"),
            ("TLS ", "LOAD ", "tls_bytes"), ("GNU_RELRO", "LOAD", "relro_bytes"),
            ("RW ", "RWE", "nx_stack"), ("Flags: NOW", "Flags: NODELETE", "bind_now"),
        ):
            with self.subTest(field=key):
                facts = release_elf_evidence(table.replace(before, after), "aarch64", [])
                self.assertFalse(facts[key])
                self.assertIn(key, " ".join(release_elf_errors(facts, "aarch64", "interpose")))

    def test_strong_imports_block_freestanding_artifacts_without_needed(self):
        table = HEADER.replace("  Class: ELF64", "  Class: ELF64\n  Data: 2's complement, little endian")
        table += """  Entry point address: 0x1000
 LOAD 0x0 0x1000 0x1000 0x40 0x40 R E 0x1000
 TLS 0x00 0x00 0x00 0x00 0x80 R 0x8
 GNU_RELRO 0x10 0x10 0x10 0x10 0x40 R 0x1
 GNU_STACK 0x00 0x00 0x00 0x00 0x00 RW 0x10
 0x1e (FLAGS) BIND_NOW
00000000001ff8 000000000407 R_X86_64_TLSDESC 0
"""
        functions = ("malloc", "calloc", "free", "realloc", "malloc_abi_lookup", "frankenlibc_membrane_lookup")
        assembly = [f"0000000000001000 <{name}>:" for name in functions]
        optional = table.replace("imported@V2 (2)", "__gmon_start__")
        facts = release_elf_evidence(optional, "x86_64", assembly)
        self.assertEqual(release_elf_errors(facts, "x86_64", "standalone-replace"), [])
        interpreter_metadata(optional, "loader")
        for kind, symbol in (("FUNC", "fopen"), ("TLS", "errno"), ("OBJECT", "stdin"),
                             ("NOTYPE", "hook"), ("FUNC", "free@GLIBC_2.2.5 (2)")):
            with self.subTest(symbol=symbol):
                changed = optional.replace("FUNC WEAK DEFAULT UND __gmon_start__",
                                           f"{kind} GLOBAL DEFAULT UND {symbol}")
                self.assertEqual(parse_elf(optional), parse_elf(changed))
                observed = release_elf_evidence(changed, "x86_64", assembly)
                self.assertEqual(observed["needed"], [])
                self.assertEqual(release_elf_errors(observed, "x86_64", "interpose"), [])
                errors = release_elf_errors(observed, "x86_64", "standalone-replace")
                self.assertEqual(len(errors), 1)
                self.assertIn(symbol.split()[0], errors[0])
                with self.assertRaisesRegex(ValueError, "required dynamic imports"):
                    interpreter_metadata(changed, "loader")
        self.assertEqual(facts["dynamic_imports"], {"required": [], "weak": ["__gmon_start__"]})
        for symbol in ("fopen@GLIBC_2.2.5 (2)", "__libc_free", "__tls_get_addr", "_Unwind_Resume",
                       "__gcc_personality_v0", "posix_spawn_file_actions_addchdir"):
            with self.subTest(weak=symbol):
                changed = optional.replace("__gmon_start__", symbol)
                facts = release_elf_evidence(changed, "x86_64", assembly)
                self.assertEqual(release_elf_errors(facts, "x86_64", "interpose"), [])
                self.assertEqual(release_elf_errors(facts, "x86_64", "standalone-replace"),
                                 [f"weak host runtime import: {symbol.split()[0]}"])
                with self.assertRaisesRegex(ValueError, "weak host runtime import"):
                    interpreter_metadata(changed, "loader")

    def test_import_evidence_requires_the_complete_dynamic_table(self):
        for invalid in (HEADER.replace(".dynsym", ".symtab"), HEADER.replace("6 entries", "7 entries"),
                        HEADER.replace("imported@V2 (2)", ""), HEADER.replace("(2)", "truncated")):
            with self.subTest(table=invalid), self.assertRaises(ValueError):
                release_elf_evidence(invalid, "x86_64", [])
        arm = HEADER.replace("WEAK DEFAULT UND", "GLOBAL DEFAULT [VARIANT_PCS] UND")
        decoy = HEADER.replace(".dynsym", ".symtab").replace("imported@V2", "decoy")
        self.assertEqual(release_elf_evidence(arm + decoy, "aarch64", [])["dynamic_imports"],
                         {"required": ["imported@V2"], "weak": []})

    def test_real_extension_cannot_supply_standalone_libc(self):
        # A Python extension can have no DT_NEEDED while relying on its caller
        # for the entire Python API. Inspect it without loading the extension.
        extension = next(Path(sysconfig.get_config_var("DESTSHARED")).glob("_asyncio.*.so"), None)
        if extension is None:
            self.skipTest("requires a shared _asyncio module")
        table = read_library(extension)[1]
        if dynamic(table, extension)[0]:
            self.skipTest("requires _asyncio built without DT_NEEDED")
        output = subprocess.check_output(["nm", "-D", "--undefined-only", "--", extension],
                                         text=True, timeout=30)
        rows = [line.split() for line in output.splitlines()]
        required = sorted(name for bind, name in rows if bind == "U")
        weak = sorted(name for bind, name in rows if bind in ("w", "v"))
        self.assertTrue(required)
        self.assertEqual(release_elf_evidence(table, os.uname().machine, [])["dynamic_imports"],
                         {"required": required, "weak": weak})
        libc = next(Path(line.split()[-1]) for line in Path("/proc/self/maps").read_text().splitlines()
                    if line.endswith("/libc.so.6"))
        loader = libc.with_name(INTERPRETER_ALIASES[identity(table)[2]])
        with self.assertRaisesRegex(ValueError, f"{len(required)} required dynamic imports"):
            link_providers(["readelf"], loader, extension, [])
        run = subprocess.run([sys.executable, "-B", Path(__file__).with_name("audit_abi_exports.py"),
                              "--frankenos-runtime", extension, "--consumer", loader],
                             capture_output=True, text=True, timeout=30)
        self.assertEqual(run.returncode, 2, run.stderr or run.stdout)
        self.assertIn(f"{len(required)} required dynamic imports", run.stderr)

    @unittest.skipUnless(os.uname().machine == "x86_64", "GNU x86-64 TLS dialects")
    def test_real_link_distinguishes_allocator_tls_and_linker_flags_with_identical_exports(self):
        work = Path(tempfile.mkdtemp(prefix="abi-tls-"))
        source = """
            static __thread unsigned long state;
            extern void *__tls_get_addr(void *);
            void *unrelated(void *p) { return __tls_get_addr(p); }
            void *malloc(unsigned long n) { state = n; return &state; }
            void free(void *p) { state = 0; }
            void *calloc(unsigned long n, unsigned long m) { return malloc(n * m); }
            void *realloc(void *p, unsigned long n) { return malloc(n); }
            void *malloc_abi_lookup(void) { return &state; }
            void *frankenlibc_membrane_lookup(void *p) {
            #ifdef RESOLVER
                return __tls_get_addr(p);
            #else
                return &state;
            #endif
            }
        """

        def link(name, *flags):
            library = work / name
            subprocess.run(["gcc", "-O2", "-fPIC", "-shared", "-nostdlib", "-fno-builtin",
                            "-mtls-dialect=gnu2", "-Wl,-z,now,-z,relro,-z,noexecstack", *flags,
                            "-x", "c", "-", "-o", library], input=source, text=True, check=True, timeout=30)
            digest, table = read_library(library)
            return table, inspect_release_elf(library, digest, table, "x86_64")

        table, facts = link("good.so")
        self.assertIn("__tls_get_addr", table)
        self.assertEqual(release_elf_errors(facts, "x86_64", "interpose"), [])
        for name, flags, expected in (
            ("classic", ["-mtls-dialect=gnu"], ["descriptor_count", "malloc", "__tls_get_addr"]),
            ("mixed", ["-DRESOLVER"], ["frankenlibc_membrane_lookup", "__tls_get_addr"]),
            ("got", ["-DRESOLVER", "-fno-plt"], ["frankenlibc_membrane_lookup", "__tls_get_addr"]),
            ("lazy", ["-Wl,-z,lazy,-z,norelro,-z,execstack"], ["bind_now", "relro_bytes", "nx_stack"]),
        ):
            with self.subTest(name=name):
                other, facts = link(name + ".so", *flags)
                self.assertEqual(set(parse_elf(table)[1]), set(parse_elf(other)[1]))
                errors = " ".join(release_elf_errors(facts, "x86_64", "interpose"))
                for needle in expected:
                    self.assertIn(needle, errors)


class StartupImports(unittest.TestCase):
    # A pure .tbss module still needs a slot, even without any exported TLS.
    TLS = "  TLS 0x02cd90 0x02cd90 0x02cd90 0x000000 0x000008 R 0x8\n"

    def table(self, *needed, symbol="FUNC WEAK DEFAULT UND optional", definition="FUNC GLOBAL DEFAULT 1 api",
              machine="Advanced Micro Devices X86-64"):
        table = HEADER.partition("Version definition section")[0].replace(
            "  Class: ELF64", "  Class: ELF64\n  Data: 2's complement, little endian")
        table = table.replace("Advanced Micro Devices X86-64", machine)
        table = table.replace("FUNC WEAK DEFAULT UND imported@V2 (2)", symbol)
        table = table.replace("FUNC GLOBAL DEFAULT 1 convert@@V2", definition)
        return table + "".join(f" 0x01 (NEEDED) Shared library: [{name}]\n" for name in needed)

    def verdicts(self, programs, libraries, runtime=None, *, image=None, image_root=None):
        paths = {name: Path(name) for name in libraries}
        providers = {name: provider_abi(table) for name, table in libraries.items()}
        if runtime:
            providers["libc.so.6"] = provider_abi(runtime)
            providers["libresolv.so.2"] = providers["libc.so.6"]
        tables = {Path(name): table for name, table in {**programs, **libraries}.items()}
        target = identity(next(iter(tables.values())))
        reports = [consumer_report(path, hashlib.sha256(table.encode()).hexdigest(), table,
                                   target, providers, None) for path, table in tables.items()]
        check = image_binding_check(image_root, image, providers["libc.so.6"]) if image_root else None
        scopes = startup_scopes(tables, paths, providers, check_binding=check)
        return {row["root"]: row for row in qualify_startup_scopes(reports, scopes, False)}

    def test_direct_dns_follows_the_first_definition_in_each_scope(self):
        for machine in INTERPRETER_ALIASES:
            root = Path(tempfile.mkdtemp(prefix="abi-files-only-"))
            (root / "etc").mkdir()
            (root / "etc/nsswitch.conf").write_text("hosts: files\n")
            (root / "etc/hosts").write_text("127.0.0.1 localhost\n")
            for name in ("res_query", "__res_search", "res_nsend", "__res_nquerydomain",
                         "__res_context_query", "__res_context_search", "__res_context_send",
                         "_nss_dns_gethostbyname4_r", "_nss_dns_getnetbyaddr_r"):
                with self.subTest(machine=machine, name=name):
                    definition = f"FUNC GLOBAL DEFAULT 1 {name}"
                    runtime = self.table(definition=definition, machine=machine)
                    plugin = self.table("libresolv.so.2", symbol=f"FUNC GLOBAL DEFAULT UND {name}", machine=machine)
                    programs = {"client": self.table("plugin", machine=machine),
                                "local": self.table("plugin", definition=definition, machine=machine)}
                    rows = self.verdicts(programs, {"plugin": plugin}, runtime,
                                         image=image_configuration(root, None), image_root=root)
                    self.assertFalse(rows["local"]["blocked"])
                    blocker, = rows["client"]["blockers"]
                    self.assertEqual(blocker["path"], "plugin")
                    self.assertEqual(blocker["companion_errors"], [f"{name}: missing image file etc/resolv.conf"])

            # Building packets, initializing state and NSS lookups do not
            # independently require DNS. Neither does a weak reference.
            (root / "etc/resolv.conf").write_text("nameserver ::1\n")
            for binding, name in (("WEAK", "res_query"), ("GLOBAL", "res_mkquery"), ("GLOBAL", "__res_ninit"),
                                  ("WEAK", "__res_context_query"), ("GLOBAL", "__res_context_mkquery"),
                                  ("GLOBAL", "__res_context_hostalias"), ("GLOBAL", "__resolv_context_get"),
                                  ("GLOBAL", "getaddrinfo"), ("GLOBAL", "_nss_dns_getcanonname_r")):
                with self.subTest(machine=machine, name=name):
                    runtime = self.table(definition=f"FUNC GLOBAL DEFAULT 1 {name}", machine=machine)
                    app = self.table("libc.so.6", symbol=f"FUNC {binding} DEFAULT UND {name}", machine=machine)
                    image = image_configuration(root, None)
                    rows = self.verdicts({"app": app}, {}, runtime, image=image, image_root=root)
                    self.assertFalse(rows["app"]["blocked"])
                    self.assertNotIn("etc/resolv.conf", image["files_sha256"])

    def test_native_libresolv_context_imports(self):
        libc = next(Path(line.split()[-1]) for line in Path("/proc/self/maps").read_text().splitlines()
                    if line.endswith("/libc.so.6"))
        self.check_libresolv_context(libc.parent)

    def test_aarch64_libresolv_context_imports(self):
        self.check_libresolv_context(Path("/usr/aarch64-linux-gnu/lib"))

    def check_libresolv_context(self, directory):
        # Inspect the unmodified GNU DSO as a consumer of libc's private
        # resolver API. Supply the actual target loader for its other imports.
        consumer = directory / "libresolv.so.2"
        if not consumer.is_file():
            self.skipTest(f"missing {consumer}")
        table = read_library(consumer)[1]
        required = {"__res_context_query@GLIBC_PRIVATE", "__res_context_search@GLIBC_PRIVATE"}
        if not required.issubset(dynamic_imports(table)["required"]):
            self.skipTest("requires GNU libresolv with resolver context imports")
        loader = directory / INTERPRETER_ALIASES[identity(table)[2]]
        interpreter = provider_abi(read_library(loader)[1])
        runtime = provider_abi(read_library(directory / "libc.so.6")[1])
        root = Path(tempfile.mkdtemp(prefix="abi-libresolv-"))
        (root / "etc").mkdir()
        (root / "etc/nsswitch.conf").write_text("hosts: files\n")
        (root / "etc/hosts").write_text("127.0.0.1 localhost\n")
        for data, reason in ((None, "missing image file etc/resolv.conf"),
                             (b"# empty\n", "no explicit nameserver in etc/resolv.conf"),
                             (b"nameserver 192.0.2.53\n", None)):
            with self.subTest(data=data):
                if data:
                    (root / "etc/resolv.conf").write_bytes(data)
                image = image_configuration(root, None)
                self.assertFalse(image["blocked"])
                check = image_binding_check(root, image, runtime)
                scope, = startup_scopes({consumer: table}, {}, {"libc.so.6": runtime}, interpreter,
                                        check_binding=check)
                expected = {consumer: {f"{name}: {reason}" for name in required}} if reason else {}
                self.assertEqual(scope.errors, expected)
                if data:
                    self.assertEqual(image["files_sha256"]["etc/resolv.conf"], hashlib.sha256(data).hexdigest())

    def files_binding(self, root, machine, name):
        definition = f"FUNC GLOBAL DEFAULT 1 {name}"
        runtime = self.table(definition=definition, machine=machine)
        plugin = self.table("libc.so.6", symbol=f"FUNC GLOBAL DEFAULT UND {name}", machine=machine)
        programs = {"client": self.table("plugin", machine=machine),
                    "local": self.table("plugin", definition=definition, machine=machine),
                    "weak": self.table("libc.so.6", symbol=f"FUNC WEAK DEFAULT UND {name}", machine=machine)}
        image = image_configuration(root, None)
        self.assertFalse(image["blocked"])
        self.assertNotIn("etc/host.conf", image["files_sha256"])
        rows = self.verdicts(programs, {"plugin": plugin}, runtime, image=image, image_root=root)
        self.assertFalse(rows["local"]["blocked"])
        self.assertFalse(rows["weak"]["blocked"])
        return rows["client"], image

    def test_direct_hosts_file_bindings_in_a_dns_only_image(self):
        root = Path(tempfile.mkdtemp(prefix="abi-dns-only-"))
        (root / "etc").mkdir()
        (root / "etc/nsswitch.conf").write_text("hosts: dns\n")
        (root / "etc/resolv.conf").write_text("nameserver 192.0.2.53\n")
        # gethostton reads ethers even when hosts is absent.
        (root / "etc/ethers").write_text("02:00:00:00:00:19 flc-host\n")
        direct = ("_gethtent", "_gethtbyname", "_gethtbyname2", "_gethtbyaddr",
                  "_nss_files_sethostent", "_nss_files_gethostent_r", "_nss_files_getcanonname_r",
                  "_nss_files_gethostbyname_r", "_nss_files_gethostbyname2_r", "_nss_files_gethostbyname3_r",
                  "_nss_files_gethostbyname4_r", "_nss_files_gethostbyaddr_r", "_nss_files_gethostbyaddr2_r")
        ordinary = ("getaddrinfo", "gethostent_r", "gethostbyname", "_sethtent", "_nss_files_endhostent",
                    "_nss_files_gethostton_r", "_nss_dns_gethostbyname_r")
        for machine in INTERPRETER_ALIASES:
            for name in direct + ordinary:
                with self.subTest(machine=machine, name=name):
                    client, _ = self.files_binding(root, machine, name)
                    self.assertEqual(client["blocked"], name in direct)
                    if name in direct:
                        blocker, = client["blockers"]
                        self.assertEqual(blocker["path"], "plugin")
                        self.assertEqual(blocker["companion_errors"], [f"{name}: missing image file etc/hosts"])

        data = b"192.0.2.81 image-test.invalid\n"
        (root / "etc/hosts").write_bytes(data)
        name = "_nss_files_gethostbyname_r"
        runtime = self.table(definition=f"FUNC GLOBAL DEFAULT 1 {name}")
        app = self.table("libc.so.6", symbol=f"FUNC GLOBAL DEFAULT UND {name}")
        image = image_configuration(root, None)
        self.assertNotIn("etc/hosts", image["files_sha256"])
        rows = self.verdicts({"app": app}, {}, runtime, image=image, image_root=root)
        self.assertFalse(rows["app"]["blocked"])
        self.assertEqual(image["files_sha256"]["etc/hosts"], hashlib.sha256(data).hexdigest())

    def test_direct_host_conf_only_for_files_name_lookups(self):
        root = Path(tempfile.mkdtemp(prefix="abi-host-conf-"))
        (root / "etc").mkdir()
        (root / "etc/nsswitch.conf").write_text("hosts: dns\n")
        (root / "etc/resolv.conf").write_text("nameserver 192.0.2.53\n")
        (root / "etc/hosts").write_text("192.0.2.81 image.test\n")
        conf = root / "etc/host.conf"
        conf.write_text("multi yes\n")
        uses_multi = ("_nss_files_gethostbyname_r", "_nss_files_gethostbyname2_r",
                      "_nss_files_gethostbyname3_r", "_nss_files_gethostbyname4_r")
        for machine in INTERPRETER_ALIASES:
            for name in (*uses_multi, "getaddrinfo", "_gethtbyname2", "_nss_files_gethostbyaddr_r",
                         "_nss_files_getcanonname_r", "_nss_files_gethostent_r"):
                with self.subTest(machine=machine, name=name):
                    client, image = self.files_binding(root, machine, name)
                    self.assertEqual(client["blocked"], name in uses_multi)
                    self.assertEqual("etc/host.conf" in image["files_sha256"], name in uses_multi)
                    if name in uses_multi:
                        blocker, = client["blockers"]
                        self.assertEqual(blocker["path"], "plugin")
                        self.assertIn("etc/host.conf:1", blocker["companion_errors"][0])

        conf.write_bytes(b"multi on\n")
        for machine in INTERPRETER_ALIASES:
            client, image = self.files_binding(root, machine, "_nss_files_gethostbyname4_r")
            self.assertFalse(client["blocked"])
            self.assertTrue(image["hosts_multi"])
            self.assertEqual(image["files_sha256"]["etc/host.conf"], hashlib.sha256(conf.read_bytes()).hexdigest())

    def test_netdb_files_follow_the_winning_binding(self):
        root = Path(tempfile.mkdtemp(prefix="abi-netdb-"))
        (root / "etc").mkdir()
        (root / "etc/nsswitch.conf").write_text("hosts: files\n")
        (root / "etc/hosts").write_text("127.0.0.1 localhost\n")
        cases = {
            "services": "setservent getservent getservbyname getservbyport",
            "protocols": "setprotoent getprotoent getprotobyname getprotobynumber",
            "networks": "setnetent getnetent getnetbyname getnetbyaddr",
            "rpc": "setrpcent getrpcent getrpcbyname getrpcbynumber",
            "passwd": "setpwent getpwent getpwnam getpwuid",
            "group": "setgrent getgrent getgrnam getgrgid",
            "shadow": "setspent getspent getspnam",
            "gshadow": "setsgent getsgent getsgnam",
            "aliases": "setaliasent getaliasent getaliasbyname",
        }
        expected = {"ethers": "ether_ntohost ether_hostton _nss_files_setetherent _nss_files_getetherent_r "
                              "_nss_files_gethostton_r _nss_files_getntohost_r".split(),
                    "netgroup": "innetgr setnetgrent _nss_files_setnetgrent __internal_setnetgrent".split()}
        for database, names in cases.items():
            rewind, *lookups = names.split()
            reentrant = [name + "_r" for name in lookups]
            expected[database] = [rewind, *lookups, *reentrant]
            expected[database].extend("_nss_files_" + name for name in (rewind, *reentrant))
        expected["passwd"].append("getpw")
        expected["group"].extend(("initgroups", "getgrouplist", "_nss_files_initgroups_dyn"))
        for machine in INTERPRETER_ALIASES:
            for database, names in expected.items():
                for name in names:
                    with self.subTest(machine=machine, name=name):
                        definition = f"FUNC GLOBAL DEFAULT 1 {name}"
                        runtime = self.table(definition=definition, machine=machine)
                        plugin = self.table("libc.so.6", symbol=f"FUNC GLOBAL DEFAULT UND {name}", machine=machine)
                        programs = {"client": self.table("plugin", machine=machine),
                                    "local": self.table("plugin", definition=definition, machine=machine),
                                    "weak": self.table("libc.so.6", symbol=f"FUNC WEAK DEFAULT UND {name}",
                                                       machine=machine)}
                        image = image_configuration(root, None)
                        rows = self.verdicts(programs, {"plugin": plugin}, runtime, image=image, image_root=root)
                        self.assertFalse(image["blocked"])
                        self.assertFalse(rows["local"]["blocked"])
                        self.assertFalse(rows["weak"]["blocked"])
                        blocker, = rows["client"]["blockers"]
                        self.assertEqual(blocker["path"], "plugin")
                        self.assertEqual(blocker["companion_errors"], [f"{name}: missing image file etc/{database}"])

    def test_account_policy_inheritance_and_direct_compat_bindings(self):
        root = Path(tempfile.mkdtemp(prefix="abi-accounts-"))
        (root / "etc").mkdir()
        (root / "etc/hosts").write_text("127.0.0.1 localhost\n")
        for database in ("passwd", "group", "shadow", "gshadow", "aliases"):
            (root / "etc" / database).write_text("# local accounts\n")

        def verify(policy, names, error=None):
            (root / "etc/nsswitch.conf").write_text("hosts: files\n" + policy)
            for name in names.split():
                with self.subTest(name=name, policy=policy):
                    image = image_configuration(root, None)
                    self.assertFalse(image["blocked"], image)
                    runtime = self.table(definition=f"FUNC GLOBAL DEFAULT 1 {name}")
                    app = self.table("libc.so.6", symbol=f"FUNC GLOBAL DEFAULT UND {name}")
                    row = self.verdicts({"app": app}, {}, runtime, image=image, image_root=root)["app"]
                    self.assertEqual(row["blocked"], bool(error), row)
                    if error:
                        self.assertEqual(row["blockers"][0]["companion_errors"],
                                         [f"{name}: requires {error}: files in etc/nsswitch.conf"])

        disabled = "passwd:\ngroup:\ngshadow:\naliases:\n"
        verify(disabled, "getspnam getspent_r", "shadow")
        verify(disabled, "getgrouplist initgroups", "initgroups")
        verify(disabled, "getaliasbyname", "aliases")
        verify(disabled, "getsgnam_r", "gshadow")
        verify(disabled, "_nss_files_getspnam_r _nss_files_initgroups_dyn _nss_files_getaliasbyname_r "
                         "_nss_files_setsgent getgroups fgetpwent_r sgetspent_r _nss_files_parse_grent")
        verify(disabled + "shadow: files\ninitgroups: files\n", "getspnam getgrouplist")
        verify("group: files\ninitgroups:\n", "getgrnam")
        verify("group: files\ninitgroups:\n", "getgrouplist", "initgroups")
        backends = "passwd_compat: files\nshadow_compat: files\ngroup_compat: files\n"
        verify("passwd: compat\ngroup: compat\n" + backends, "getpwnam getspnam getgrgid initgroups")
        for db, operations in (("passwd", "setpwent getpwent_r getpwnam_r getpwuid_r"),
                               ("shadow", "setspent getspent_r getspnam_r"),
                               ("group", "setgrent getgrent_r getgrnam_r getgrgid_r initgroups_dyn")):
            names = " ".join("_nss_compat_" + op for op in operations.split())
            verify("", names, db + "_compat")
            verify(f"{db}_compat: nis files\n", names, db + "_compat")
            verify(f"{db}_compat: files nis\n", names)

    def test_netdb_dns_disabled_sources_and_cursor_only_calls(self):
        root = Path(tempfile.mkdtemp(prefix="abi-netdb-policy-"))
        (root / "etc").mkdir()
        (root / "etc/nsswitch.conf").write_text("hosts: dns\nnetworks: dns\nservices:\n")
        (root / "etc/resolv.conf").write_text("nameserver 192.0.2.53\n")
        for name, reason in (
                ("getnetbyname", None), ("getnetbyaddr_r", None),
                ("getnetent_r", "requires networks: files"),
                ("_nss_files_getnetbyname_r", "missing image file etc/networks"),
                ("getservbyname", "requires services: files"),
                ("_nss_files_getservbyname_r", "missing image file etc/services"),
                ("endservent", None), ("_nss_files_endprotoent", None), ("endrpcent", None),
                ("ether_line", None), ("ether_aton_r", None), ("getnetgrent_r", None),
                ("_nss_files_getnetgrent_r", None), ("__internal_endnetgrent", None)):
            with self.subTest(name=name):
                image = image_configuration(root, None)
                self.assertFalse(image["blocked"])
                runtime = self.table(definition=f"FUNC GLOBAL DEFAULT 1 {name}")
                app = self.table("libc.so.6", symbol=f"FUNC GLOBAL DEFAULT UND {name}")
                row = self.verdicts({"app": app}, {}, runtime, image=image, image_root=root)["app"]
                self.assertEqual(row["blocked"], bool(reason), row)
                if reason:
                    self.assertIn(f"{name}: {reason}", row["blockers"][0]["companion_errors"][0])

    def test_dynamic_relocations_are_checked_per_machine_and_program(self):
        source = (Path(__file__).resolve().parents[1] / "tools/ld_frankenlibc/src/lib.rs").read_text()
        for arch, machine, bad, label in (("x86_64", "Advanced Micro Devices X86-64", 2, "R_X86_64_PC32"),
                                           ("aarch64", "AArch64", 258, "R_AARCH64_ABS32")):
            with self.subTest(machine=machine):
                # Exercise every kind declared in the loader, including the
                # x86-only SIZE pair. The symbol index occupies the high word.
                module = source.split(f'#[cfg(target_arch = "{arch}")]\nmod arch_reloc {{', 1)[1].split("}", 1)[0]
                kinds = re.findall(r"pub const R_\w+: u32 = (\d+);", module)
                self.assertEqual(STARTUP_RELOCATIONS[machine], set(map(int, kinds)))
                library = self.table(machine=machine)
                library += f" 0x08 (RELASZ) {24 * len(kinds)} (bytes)\n"
                library += f"'RELA' relocation section at offset 0x200 contains {24 * len(kinds)} bytes:\n"
                for kind in kinds:
                    library += f"0000000000001120  00000004{int(kind):08x} R_TEST  0000000000002000 api + 0\n"
                self.assertEqual(unsupported_loader_requirements(library), [])
                programs = {"using": self.table("wrapper", machine=machine), "other": self.table(machine=machine)}
                foreign = 8 if arch == "aarch64" else 1027
                for kind, name in ((bad, label), (foreign, "R_TEST"), (0xffffffff, "unrecognized: ffffffff")):
                    plugin = self.table(machine=machine) + " 0x02 (PLTRELSZ) 24 (bytes)\n 0x14 (PLTREL) RELA\n"
                    plugin += "'PLT' relocation section at offset 0x400 contains 24 bytes:\n"
                    plugin += f"0000000000001220  00000004{kind:08x} {name}  0000000000002000 api + 0\n"
                    with self.assertRaisesRegex(ValueError, "unsupported ELF requirements"):
                        dynamic(plugin, "plugin")
                    verdicts = self.verdicts(programs, {"wrapper": self.table("plugin", machine=machine),
                                                        "plugin": plugin})
                    self.assertFalse(verdicts["other"]["blocked"])
                    self.assertTrue(verdicts["using"]["blocked"])
                    blocker, = verdicts["using"]["blockers"]
                    self.assertEqual(blocker["path"], "plugin")
                    reason, = blocker["unsupported_loader_requirements"]
                    self.assertIn(f"relocation type {kind}", reason)

    def test_dynamic_relocation_formats_and_self_relocation(self):
        for machine, relative, symbolic in (("Advanced Micro Devices X86-64", 8, 6), ("AArch64", 1027, 1025)):
            with self.subTest(machine=machine):
                table = self.table(machine=machine)
                relr = table + " 0x24 (RELR) 0x400\n 0x23 (RELRSZ) 16 (bytes)\n 0x25 (RELRENT) 8 (bytes)\n"
                self.assertEqual(unsupported_loader_requirements(relr), [])
                for bad in (relr.replace("16 (bytes)", "15 (bytes)"), relr.replace("8 (bytes)", "4 (bytes)"),
                            relr.replace("(RELR)", "(OTHER)"), table + " 0x12 (RELSZ) 16 (bytes)\n",
                            table + " 0x02 (PLTRELSZ) 16 (bytes)\n 0x14 (PLTREL) REL\n",
                            table + " 0x02 (PLTRELSZ) 24 (bytes)\n"):
                    with self.assertRaisesRegex(ValueError, "unsupported ELF requirements"):
                        dynamic(bad, "plugin")
                rela = " 0x08 (RELASZ) 24 (bytes)\n'RELA' relocation section at offset 0x200 contains 24 bytes:\n"
                with self.assertRaisesRegex(ValueError, "incomplete RELA relocation evidence"):
                    dynamic(table + rela, "plugin")
                loader = table + " 0x0e (SONAME) Library soname: [ld-frankenlibc.so]\n"
                # The interpreter relocates itself before ordinary symbol lookup.
                for kind in (relative, symbolic):
                    row = f"0000000000001120  00000000{kind:08x} R_TEST  0\n"
                    self.assertEqual(unsupported_loader_requirements(relr + rela + row), [])
                    self.assertEqual(bool(unsupported_loader_requirements(loader + rela + row)), kind == symbolic)
                    with self.assertRaisesRegex(ValueError, "invalid DT_RELAENT"):
                        dynamic(table + " 0x09 (RELAENT) 16 (bytes)\n" + rela + row, "plugin")
                plt = loader + " 0x02 (PLTRELSZ) 24 (bytes)\n 0x14 (PLTREL) RELA\n"
                plt += "'PLT' relocation section at offset 0x400 contains 24 bytes:\n"
                with self.assertRaisesRegex(ValueError, f"relocation type {relative}"):
                    dynamic(plt + f"0000000000001120  00000000{relative:08x} R_TEST  0\n", "loader")

    def test_plt_only_requires_the_file_range_and_dynamic_symbols(self):
        load = " LOAD 0x300 0x10300 0x10300 0x60 0x100 R 0x1000\n"
        header = self.table(machine="AArch64") + load + """ 0x02 (PLTRELSZ) 48 (bytes)
 0x14 (PLTREL) RELA
 0x17 (JMPREL) 0x10330
 0x06 (SYMTAB) 0x218
"""
        sections = """ [ 3] .dynsym DYNSYM 0000000000000218 000218 000078 18 A 4 1 8
 [ 7] .rela.plt RELA 0000000000010330 000330 000030 18 AI 3 15 8

Relocation section '.rela.plt' at offset 0x330 contains 2 entries:
    Offset             Info             Type
0000000000020000  0000000100000402 R_AARCH64_JUMP_SLOT    0000000000000000 first + 0
0000000000020008  0000000200000402 R_AARCH64_JUMP_SLOT    0000000000000000 second + 0

Relocation section '.rela.text' at offset 0x500 contains 1 entry:
0000000000020000  0000000100000102 R_AARCH64_ABS32        0000000000000000 debug + 0
"""
        prefix = header + "'PLT' relocation section at offset 0x330 contains 48 bytes:\n"
        rows = plt_only_rows(header, sections)
        self.assertEqual(rows.count("R_AARCH64_JUMP_SLOT"), 2)
        self.assertNotIn("debug", rows)
        self.assertEqual(unsupported_loader_requirements(prefix + rows), [])
        with self.assertRaisesRegex(ValueError, "relocation type 258"):
            dynamic(prefix + rows.replace("0100000402", "0100000102"), "plugin")
        with self.assertRaisesRegex(ValueError, "incomplete PLT relocation evidence"):
            dynamic(prefix + rows.rsplit("\n", 1)[0], "plugin")
        with self.assertRaisesRegex(ValueError, "inconsistent PLT relocation rows"):
            plt_only_rows(header, sections.replace("0000000000020008", "truncated"))
        for invalid in (header + load, header + " 0x09 (RELAENT) 16 (bytes)\n",
                        header.replace("0x100 ", "0x40 "), header + " 0x07 (RELA) 0x100\n",
                        header + " 0x17 (JMPREL) 0x10330\n", header.replace("48 (bytes)", "40 (bytes)"),
                        header.replace("0x60 ", "0x5f "), header.replace("(PLTREL) RELA", "(PLTREL) REL"),
                        header.replace("0x10330", "0x10320"), header.replace("0x218", "0x220")):
            with self.subTest(header=invalid), self.assertRaises(ValueError):
                plt_only_rows(invalid, sections)
        for old, new in (("000330", "000338"), ("000030 18", "000030 10"), ("000030 18", "000018 18"),
                         ("AI 3", "AI 2"), ("offset 0x330", "offset 0x340"), ("2 entries", "1 entry"),
                         ("10330", "10338"), (".rela.plt", ".rela.dyn")):
            with self.subTest(field=old), self.assertRaises(ValueError):
                plt_only_rows(header, sections.replace(old, new))

    def test_real_plt_only_uses_dynamic_range_and_keeps_relocation_checks(self):
        # Inspect a private copy only. Remove the non-PLT dynamic tags while
        # leaving the section table and all the original relocations intact.
        app = Path("/usr/bin/locale")
        data = bytearray(app.read_bytes())
        machine = struct.unpack_from("<H", data, 18)[0]
        if machine not in (62, 183):
            self.skipTest("requires x86-64 or AArch64 GNU locale")
        headers = subprocess.check_output(["readelf", "-dWr", app], env={**os.environ, "LC_ALL": "C"},
                                          text=True, timeout=30)
        dynamic_table = re.search(r"Dynamic section at offset (0x\w+) contains (\d+) entries", headers)
        relocations = re.search(r"Relocation section '\.rela\.plt' at offset (0x\w+) contains (\d+) entr", headers)
        start = int(dynamic_table[1], 16)
        for offset in range(start, start + int(dynamic_table[2]) * 16, 16):
            if struct.unpack_from("<Q", data, offset)[0] in (7, 8, 9):
                struct.pack_into("<QQ", data, offset, 21, 0)  # DT_DEBUG
        work = Path(tempfile.mkdtemp(prefix="abi-plt-only-"))
        path = work / "plt-only"
        path.write_bytes(data)
        table = read_library(path)[1]
        self.assertIn("'PLT' relocation section", table)
        self.assertNotIn("'RELA' relocation section", table)
        self.assertNotIn("<missing or corrupt dynamic tag", table)
        self.assertEqual(unsupported_loader_requirements(table), [])
        bad = 2 if machine == 62 else 258
        struct.pack_into("<I", data, int(relocations[1], 16) + 8, bad)
        broken = work / "unsupported"
        broken.write_bytes(data)
        with self.assertRaisesRegex(ValueError, f"relocation type {bad}"):
            dynamic(read_library(broken)[1], broken)

    def test_real_dynamic_relocations_exclude_retained_link_time_records(self):
        app = Path("/usr/bin/locale")
        original = app.read_bytes()
        machine = struct.unpack_from("<H", original, 18)[0]
        if machine not in (62, 183):
            self.skipTest("requires x86-64 or AArch64 GNU locale")
        bad, name = (2, "R_X86_64_PC32") if machine == 62 else (258, "R_AARCH64_ABS32")
        sections = subprocess.check_output(["readelf", "-rW", app], env={**os.environ, "LC_ALL": "C"},
                                           text=True, timeout=30)
        self.assertEqual(unsupported_loader_requirements(read_library(app)[1]), [])
        work = Path(tempfile.mkdtemp(prefix="abi-relocations-"))
        for section in ("dyn", "plt"):
            with self.subTest(section=section):
                match = re.search(rf"Relocation section '\.rela\.{section}' at offset (0x\w+)", sections)
                self.assertIsNotNone(match)
                variant = bytearray(original)
                struct.pack_into("<I", variant, int(match[1], 16) + 8, bad)
                path = work / section
                path.write_bytes(variant)
                table = read_library(path)[1]
                reason, = unsupported_loader_requirements(table)
                self.assertIn(name, reason)
                with self.assertRaisesRegex(ValueError, name):
                    dynamic(table, path)
        # Leave the unsupported relocation in .rela.plt but exclude it
        # from DT_JMPREL. A section-based check would still reject the file.
        dynamic_table = subprocess.check_output(["readelf", "-dW", app], env={**os.environ, "LC_ALL": "C"},
                                                text=True, timeout=30)
        header = re.search(r"Dynamic section at offset (0x\w+) contains (\d+) entries", dynamic_table)
        base = int(header[1], 16)
        variant = bytearray((work / "plt").read_bytes())
        for offset in range(base, base + int(header[2]) * 16, 16):
            if struct.unpack_from("<Q", variant, offset)[0] == 2:  # DT_PLTRELSZ
                struct.pack_into("<Q", variant, offset + 8, 0)
                break
        else:
            self.fail("missing DT_PLTRELSZ")
        retained = work / "retained"
        retained.write_bytes(variant)
        self.assertIn(name, subprocess.check_output(["readelf", "-rW", retained], text=True, timeout=30))
        self.assertEqual(unsupported_loader_requirements(read_library(retained)[1]), [])

    def test_static_tls_limit_matches_loader_and_thread_layout(self):
        root = Path(__file__).resolve().parents[1]
        for source in ("tools/ld_frankenlibc/src/lib.rs", "crates/frankenlibc-core/src/pthread/thread.rs"):
            with self.subTest(source=source):
                limits = re.findall(r"\bconst MAX_STATIC_TLS_MODULES: usize = (\d+);", (root / source).read_text())
                self.assertEqual(limits, [str(MAX_STATIC_TLS_MODULES)])

    def test_static_tls_capacity_is_per_program(self):
        for machine in INTERPRETER_ALIASES:
            with self.subTest(machine=machine):
                # The last module closes a cycle. Every root also reaches
                # libc twice and a zero-size segment through the same chain.
                runtime = self.table(machine=machine) + self.TLS.replace("0x000000", "0x000004")
                libraries = {"m0": self.table("m0", "libc.so.6", machine=machine)
                             + self.TLS.replace("0x000008", "0x000000")}
                for i in range(1, 128):
                    module = self.table(f"m{i - 1}", machine=machine).replace("TLS GLOBAL", "OBJECT GLOBAL")
                    libraries[f"m{i}"] = module + self.TLS
                programs = {str(n): self.table(f"m{n - 2}", "libc.so.6", machine=machine) + self.TLS
                            for n in (63, 64, 65, 127, 128, 129)}
                rows = self.verdicts(programs, libraries, runtime)
                self.assertTrue(rows["129"]["blocked"])
                blocker, = rows["129"]["blockers"]
                self.assertEqual(blocker["path"], "129")
                self.assertEqual(blocker["companion_errors"],
                                 ["too many startup static TLS modules (129, maximum 128)"])
                for name in programs:
                    self.assertEqual(rows[name]["blocked"], name == "129")
                    self.assertEqual(rows[name]["static_tls_modules"], int(name))
                    self.assertEqual(rows[name]["static_tls_limit"], 128)

                # Installed PIEs use the same test. Several runtime SONAMEs
                # alias one mapping and must not consume extra TLS slots.
                aliases = dict.fromkeys(("libc.so.6", "libm.so.6", "libpthread.so.0"), provider_abi(runtime))
                aliases.update({name: provider_abi(table) for name, table in libraries.items()})
                plan = LinkPlan(identity(runtime), {name: Path(name) for name in libraries}, [], aliases)
                app = self.table("m126", "libm.so.6", "libpthread.so.0", machine=machine) + self.TLS
                plan.check_imports(Path("app"), app)
                with self.assertRaisesRegex(ValueError, "too many startup static TLS modules"):
                    plan.check_imports(Path("app"), app.replace("[m126]", "[m127]"))

    def test_static_tls_requires_nonempty_program_headers(self):
        # All these tables contain a TLS symbol, none occupies a slot.
        libs = {f"dso{i}": self.table() for i in range(257)}
        rows = self.verdicts({"large": self.table(*libs), "missing": self.table("absent")},
                             libs, self.table() + self.TLS)
        self.assertFalse(rows["large"]["blocked"])
        self.assertEqual(rows["large"]["static_tls_modules"], 0)
        self.assertIsNone(rows["missing"]["static_tls_modules"])
        for invalid in ("  TLS 0x1000\n", self.TLS * 2, self.TLS.replace("0x000000", "0x000010")):
            with self.subTest(invalid=invalid), self.assertRaisesRegex(ValueError, "PT_TLS"):
                provider_abi(self.table() + invalid)

    def test_static_tls_file_aliases_share_one_slot(self):
        libc = next(Path(line.split()[-1]) for line in Path("/proc/self/maps").read_text().splitlines()
                    if line.endswith("/libc.so.6"))
        _, table = read_library(libc)
        with tempfile.TemporaryDirectory() as directory:
            alias = Path(directory) / "alias"
            alias.symlink_to(libc)
            copy = Path(shutil.copyfile(libc, Path(directory) / "copy"))
            paths = {"original": libc, "alias": alias, "copy": copy}
            providers = {name: provider_abi(table, path=path) for name, path in paths.items()}
            scope, = startup_scopes({Path("app"): self.table(*paths)}, paths, providers)
            self.assertEqual(scope.static_tls_modules, 2)

    def test_transitive_service_requirement_survives_successful_symbol_lookup(self):
        for machine in INTERPRETER_ALIASES:
            programs = {"client": self.table("wrapper", machine=machine),
                        "lookup": self.table("libc.so.6", machine=machine)}
            for name in ("yp_bind", "yp_all", "__yp_check", "readColdStartFile", "xdr_domainname",
                         "nis_lookup", "nis_list", "nis_local_group", "nis_clone_object", "_xdr_nis_result"):
                with self.subTest(machine=machine, name=name):
                    runtime = self.table(definition=f"FUNC GLOBAL DEFAULT 1 {name}", machine=machine)
                    for binding in ("WEAK", "GLOBAL"):
                        plugin = self.table("libc.so.6", symbol=f"FUNC {binding} DEFAULT UND {name}",
                                            machine=machine)
                        rows = self.verdicts(programs, {"plugin": plugin,
                                                       "wrapper": self.table("plugin", machine=machine)}, runtime)
                        self.assertFalse(rows["lookup"]["blocked"])
                        self.assertEqual(rows["client"]["members"], ["client", "wrapper", "plugin"])
                        self.assertEqual(rows["client"]["blocked"], binding == "GLOBAL")
                        if binding == "GLOBAL":
                            blocker, = rows["client"]["blockers"]
                            self.assertEqual(blocker["path"], "plugin")
                            self.assertEqual(blocker["companion_errors"], [])
                            item, = blocker["imports"]
                            self.assertEqual(item["symbol"], name)
                            self.assertTrue(item["required"])

    def test_rpc_default_nis_sources_only_block_required_publickey_consumers(self):
        root = Path(tempfile.mkdtemp(prefix="abi-rpc-policy-"))
        (root / "etc").mkdir()
        (root / "etc/hosts").write_text("127.0.0.1 localhost\n")
        (root / "etc/nsswitch.conf").write_text("hosts: files\n")
        for name in ("getpublickey", "getsecretkey", "netname2host", "netname2user",
                     "authdes_create", "authdes_getucred", "authdes_pk_create"):
            definition = f"FUNC GLOBAL DEFAULT 1 {name}"
            runtime = self.table(definition=definition)
            programs = {"client": self.table("plugin"), "ordinary": self.table("libc.so.6"),
                        "local": self.table("plugin", definition=definition)}
            for binding in ("GLOBAL", "WEAK"):
                with self.subTest(name=name, binding=binding):
                    plugin = self.table("libc.so.6", symbol=f"FUNC {binding} DEFAULT UND {name}")
                    image = image_configuration(root, None)
                    rows = self.verdicts(programs, {"plugin": plugin}, runtime, image=image, image_root=root)
                    self.assertFalse(rows["ordinary"]["blocked"])
                    self.assertFalse(rows["local"]["blocked"])
                    required = binding == "GLOBAL" and name != "authdes_pk_create"
                    self.assertEqual(rows["client"]["blocked"], required)
                    if required:
                        blocker, = rows["client"]["blockers"]
                        self.assertEqual(blocker["path"], "plugin")
                        self.assertIn("requires publickey: files", blocker["companion_errors"][0])

    def test_rpc_files_follow_each_runtime_binding_even_with_dns(self):
        for machine in INTERPRETER_ALIASES:
            for filename, names in (("netid", ("netname2host", "netname2user", "authdes_getucred")),
                                    ("publickey", ("getpublickey", "getsecretkey", "authdes_create"))):
                root = Path(tempfile.mkdtemp(prefix="abi-rpc-data-"))
                etc = root / "etc"
                etc.mkdir()
                (etc / "hosts").write_text("127.0.0.1 localhost\n")
                (etc / "nsswitch.conf").write_text("hosts: files dns\npublickey: files\n")
                (etc / "resolv.conf").write_text("nameserver 192.0.2.53\n")
                data = b"# fixture\n"
                (etc / filename).write_bytes(data)
                other = "publickey" if filename == "netid" else "netid"
                for name in names:
                    with self.subTest(machine=machine, name=name):
                        definition = f"FUNC GLOBAL DEFAULT 1 {name}"
                        runtime = self.table(definition=definition, machine=machine)
                        plugin = self.table("libc.so.6", symbol=f"FUNC GLOBAL DEFAULT UND {name}", machine=machine)
                        programs = {"client": self.table("plugin", machine=machine)}
                        image = image_configuration(root, None)
                        self.assertFalse(image["blocked"])
                        rows = self.verdicts(programs, {"plugin": plugin}, runtime, image=image, image_root=root)
                        self.assertFalse(rows["client"]["blocked"])
                        self.assertEqual(image["files_sha256"][f"etc/{filename}"], hashlib.sha256(data).hexdigest())
                        self.assertNotIn(f"etc/{other}", image["files_sha256"])

    def test_link_plan_rejects_fixed_nis_providers_before_install(self):
        for machine in INTERPRETER_ALIASES:
            target = identity(self.table(machine=machine))
            plan = LinkPlan(target, {}, [], {})
            for name in ("nis_addmember", "nis_getservlist", "nis_write_obj", "__do_niscall3"):
                with self.subTest(machine=machine, name=name):
                    strong = self.table(symbol=f"FUNC GLOBAL DEFAULT UND {name}", machine=machine)
                    with self.assertRaisesRegex(ValueError, "unavailable NIS requirements: " + name):
                        plan.check_imports(Path("plugin"), strong, dependency=True)
                    weak = self.table(symbol=f"FUNC WEAK DEFAULT UND {name}", machine=machine)
                    plan.check_imports(Path("plugin"), weak, dependency=True)

    def test_constructor_only_dependencies_and_cycles(self):
        # No strong imports. A missing DSO or an unsupported loader tag still
        # prevents the affected program from reaching its entry point.
        programs = {"client": self.table("one", "two"), "other": self.table()}
        libs = {"one": self.table("shared"), "two": self.table("shared"),
                "shared": self.table("two", "init.so")}
        rows = self.verdicts(programs, libs)
        self.assertFalse(rows["other"]["blocked"])
        self.assertTrue(rows["client"]["blocked"])
        self.assertEqual(rows["client"]["members"], ["client", "one", "two", "shared"])
        failure, = rows["client"]["blockers"]
        self.assertEqual(failure["path"], "shared")
        self.assertEqual(failure["companion_errors"], ["missing image provider init.so"])
        libs["init.so"] = self.table() + " 0x7fffffff (FILTER) Filter library: [real.so]\n"
        failure, = self.verdicts(programs, libs)["client"]["blockers"]
        self.assertEqual(failure["unsupported_loader_requirements"], ["DT_FILTER"])
        libs["init.so"] = self.table()
        self.assertFalse(self.verdicts(programs, libs)["client"]["blocked"])

    def test_program_callbacks_and_shared_library_scopes(self):
        plugin = self.table(symbol="FUNC GLOBAL DEFAULT UND callback")
        app = self.table("plugin.so", symbol="FUNC GLOBAL DEFAULT UND api",
                         definition="FUNC GLOBAL PROTECTED 1 callback").replace("Type: DYN", "Type: EXEC")
        other = app.replace("PROTECTED", "HIDDEN")
        libraries = {"plugin.so": Path("plugin")}
        providers = {"plugin.so": provider_abi(plugin)}
        for order in (("app", app, "other", other), ("other", other, "app", app)):
            first, a, second, b = order
            errors = startup_errors({Path(first): a, Path(second): b}, libraries, providers)
            self.assertEqual(errors, {Path("plugin"): {"unresolved unversioned import callback in other"}})
            rows = self.verdicts({first: a, second: b}, {"plugin.so": plugin})
            self.assertFalse(rows["app"]["blocked"])
            self.assertTrue(rows["other"]["blocked"])
            blocker, = rows["other"]["blockers"]
            self.assertEqual(blocker["path"], "plugin.so")
            self.assertEqual(blocker["companion_errors"], ["unresolved unversioned import callback in other"])

        # The installed driver must defer callback resolution until the PIE
        # is known, then reject the incomplete program before publication.
        plan = LinkPlan(identity(app), libraries, [], providers)
        plan.check_imports(Path("plugin"), plugin, dependency=True)
        plan.check_imports(Path("app"), app)
        with self.assertRaisesRegex(ValueError, "plugin: unresolved unversioned import callback"):
            plan.check_imports(Path("other"), other)

    def test_breadth_first_scope_and_cycles(self):
        app = self.table("a", "b", symbol="FUNC GLOBAL DEFAULT UND query")
        a = self.table("leaf", symbol="FUNC GLOBAL DEFAULT UND query")
        b = self.table(symbol="FUNC WEAK DEFAULT UND optional", definition="IFUNC WEAK DEFAULT 1 query@@V2")
        leaf = self.table("a", symbol="NOTYPE GLOBAL DEFAULT UND api", definition="OBJECT GLOBAL DEFAULT 1 query")
        dsos = {"leaf": leaf, "b": b, "a": a}
        libraries = {name: Path(name) for name in dsos}
        providers = {name: provider_abi(table) for name, table in dsos.items()}
        self.assertEqual(startup_errors({Path("app"): app}, libraries, providers), {})
        # A compatible definition in another program must not mask this
        # program's incompatible first definition, even when both share a.
        other = self.table("a", symbol="FUNC GLOBAL DEFAULT UND query")
        errors = startup_errors({Path("app"): app, Path("other"): other}, libraries, providers)
        failure = "leaf: incompatible unversioned import query in other"
        self.assertEqual(errors, {Path("a"): {failure}, Path("other"): {failure}})
        # An isolated cycle must not evade checks when there is no executable.
        errors = startup_errors({}, {key: libraries[key] for key in ("leaf", "a")}, providers)
        self.assertIn(Path("a"), errors)

    def test_arm_variant_and_version_selection(self):
        root = self.table("libm.so.6", symbol="FUNC GLOBAL DEFAULT [VARIANT_PCS] UND query", machine="AArch64")
        for definition, valid in (("FUNC GLOBAL DEFAULT [VARIANT_PCS] 1 query", True),
                                  ("IFUNC GLOBAL DEFAULT [VARIANT_PCS] 1 query@@CURRENT", True),
                                  ("FUNC GLOBAL DEFAULT 1 query", False),
                                  ("FUNC GLOBAL HIDDEN [VARIANT_PCS] 1 query", False),
                                  ("FUNC GLOBAL DEFAULT [VARIANT_PCS] 1 query@PRIVATE", False),
                                  ("TLS GLOBAL DEFAULT [VARIANT_PCS] 1 query", False)):
            with self.subTest(definition=definition):
                provider = self.table(definition=definition, machine="AArch64")
                errors = startup_errors({Path("app"): root}, {}, {"libm.so.6": provider_abi(provider)})
                self.assertEqual(not errors, valid)

    def test_index_two_takes_priority_over_default(self):
        app = self.table("libc.so.6", symbol="FUNC GLOBAL DEFAULT UND convert").replace(
            "1 convert@V1", "1 local@V1")
        runtime = HEADER.replace("8 FUNC GLOBAL", "8 OBJECT GLOBAL")
        errors = startup_errors({Path("app"): app}, {}, {"libc.so.6": provider_abi(runtime)})
        self.assertEqual(errors, {Path("app"): {"libc.so.6: incompatible unversioned import convert in app"}})
        # Move the old nondefault symbol out of index 2. Now the default wins.
        runtime = runtime.replace("Index: 2", "Index: 4")
        self.assertEqual(startup_errors({Path("app"): app}, {}, {"libc.so.6": provider_abi(runtime)}), {})

    def test_versioned_function_checks_each_programs_first_matching_definition(self):
        plugin = self.table("libm.so.6", symbol="FUNC GLOBAL DEFAULT UND lookup@V2 (3)")
        plugin += """Version needs section '.gnu.version_r' contains 1 entry:
  0000: Version: 1  File: libm.so.6  Cnt: 1
  0010: Name: V2 Flags: none Version: 3
"""
        paths = {"plugin.so": Path("plugin")}
        providers = {"libm.so.6": provider_abi(HEADER.replace("convert", "lookup")),
                     "plugin.so": provider_abi(plugin)}
        self.assertEqual(companion_errors(plugin, identity(plugin), providers), [])
        good = self.table("plugin.so", definition="FUNC GLOBAL DEFAULT 1 lookup")
        for definition, incompatible in (
            ("OBJECT WEAK DEFAULT 1 lookup", True),
            ("TLS GLOBAL DEFAULT 1 lookup@V2", True),
            ("OBJECT GLOBAL DEFAULT 1 lookup@@V1", False),
            ("OBJECT GLOBAL HIDDEN 1 lookup", False),
            ("IFUNC WEAK DEFAULT 1 lookup@@V2", False),
        ):
            with self.subTest(definition=definition):
                other = self.table("plugin.so", definition=definition)
                errors = startup_errors({Path("good"): good, Path("other"): other}, paths, providers)
                failure = "other: incompatible versioned import lookup@V2 in other"
                self.assertEqual(errors, {Path("plugin"): {failure}} if incompatible else {})

    def test_copy_source_is_outside_the_executable_and_must_cover_the_destination(self):
        for machine, reloc, info in (("Advanced Micro Devices X86-64", "R_X86_64_COPY", "0000000400000005"),
                                     ("AArch64", "R_AARCH64_COPY", "0000000400000400")):
            with self.subTest(machine=machine):
                # Row 4 reserves nine bytes in the executable. Even a weak
                # destination still requires a provider in the loader's COPY phase.
                app = self.table("libc.so.6", machine=machine, definition="OBJECT WEAK DEFAULT 1 state")
                app += f"\n0000000000002000 {info} {reloc} 0000000000002000 state + 0\n"
                source = self.table(machine=machine, definition="OBJECT GLOBAL DEFAULT 1 state")
                plan = LinkPlan(identity(app), {}, [], {"libc.so.6": provider_abi(source)})
                plan.check_imports(Path("app"), app)
                self.assertEqual(dynamic_imports(app)["required"], ["state"])
                for changed, expected in ((source.replace("state", "other"), "unresolved"),
                                          (source.replace("9 OBJECT", "8 OBJECT"), "undersized"),
                                          (source.replace("9 OBJECT", "9 FUNC"), "incompatible")):
                    with self.assertRaisesRegex(ValueError, expected + " COPY import state"):
                        plan._replace(abis={"libc.so.6": provider_abi(changed)}).check_imports(Path("app"), app)
                # The relocation identifies its symbol by index, not by a
                # coincidentally matching display name or a .symtab entry.
                with self.assertRaisesRegex(ValueError, "COPY"):
                    plan.check_imports(Path("app"), app.replace(info, info.replace("00000004", "00000009")))

    def test_real_program_copy_requires_the_versioned_data_source(self):
        app = Path("/usr/bin/locale")
        table = read_library(app)[1]
        if not re.search(r"R_(X86_64|AARCH64)_COPY\s+\w+\s+stdout@GLIBC_", table):
            self.skipTest("requires a GNU locale executable with a stdout COPY relocation")
        libc = next(Path(line.split()[-1]) for line in Path("/proc/self/maps").read_text().splitlines()
                    if line.endswith("/libc.so.6"))
        provider = read_library(libc)[1]
        self.assertIn(" stdout@@GLIBC_", provider)
        plan = LinkPlan(identity(table), {}, [], {"libc.so.6": provider_abi(provider)})
        plan.check_imports(app, table)
        incomplete = subprocess.check_output(["readelf", "-hldW", "--dyn-syms", "--version-info", "--", app],
                                             env={**os.environ, "LC_ALL": "C"}, text=True, timeout=30)
        with self.assertRaisesRegex(ValueError, "missing relocation evidence"):
            plan.check_imports(app, incomplete)
        # Preserve the destination and every version node in the program
        # and the provider. Remove only the latter's stdout definition.
        changed = provider_abi(provider.replace(" stdout@@GLIBC_", " absent_stdout@@GLIBC_"))
        with self.assertRaisesRegex(ValueError, "unresolved COPY import stdout@GLIBC_"):
            plan._replace(abis={"libc.so.6": changed}).check_imports(app, table)

        # A real, unrelated provider lacks both the COPY source and the
        # versioned startup routine. Report each missing symbol once.
        wrong = libc.with_name("libm.so.6")
        run = subprocess.run([sys.executable, "-B", Path(__file__).with_name("audit_abi_exports.py"),
                              "--frankenos-runtime", wrong, "--consumer", app],
                             capture_output=True, text=True, timeout=30)
        self.assertEqual(run.returncode, 3, run.stderr or run.stdout)
        try:
            report, = json.loads(run.stdout)["consumers"]
        except (ValueError, KeyError, TypeError) as error:
            self.fail(f"invalid COPY audit response for {wrong}: {error}, stderr={run.stderr!r}")
        errors = report["companion_errors"]
        self.assertEqual(sum("COPY import stdout@" in error for error in errors), 1)
        self.assertEqual(sum("__libc_start_main@" in error for error in errors), 1)

    def test_interpreter_scope_requires_an_explicit_dependency(self):
        for machine, alias in INTERPRETER_ALIASES.items():
            with self.subTest(machine=machine):
                interpreter = provider_abi(self.table(definition="FUNC GLOBAL DEFAULT 1 __tls_get_addr",
                                                      machine=machine))
                required = "FUNC GLOBAL DEFAULT UND __tls_get_addr"
                for name in (alias, "ld-frankenlibc.so"):
                    root = self.table(name, symbol=required, machine=machine)
                    plan = LinkPlan(identity(root), {}, [], {}, interpreter)
                    plan.check_imports(Path("app"), root)
                    with self.assertRaisesRegex(ValueError, "unresolved unversioned import __tls_get_addr"):
                        plan._replace(interpreter=None).check_imports(Path("app"), root)
                with self.assertRaisesRegex(ValueError, "unresolved unversioned import __tls_get_addr"):
                    plan.check_imports(Path("app"), self.table(symbol=required, machine=machine))
                other = next(name for name in INTERPRETER_ALIASES.values() if name != alias)
                with self.assertRaisesRegex(ValueError, "wrong interpreter dependency"):
                    plan.check_imports(Path("app"), self.table(other, symbol=required, machine=machine))

    def test_versioned_interpreter_imports_require_the_actual_provider(self):
        for machine, alias in INTERPRETER_ALIASES.items():
            plain = self.table(machine=machine, definition="FUNC GLOBAL DEFAULT 1 __tls_get_addr")
            for name in (alias, "ld-frankenlibc.so"):
                with self.subTest(machine=machine, name=name):
                    requester = self.table(name, machine=machine,
                                            symbol="FUNC GLOBAL DEFAULT UND __tls_get_addr@V2 (3)")
                    requester += f"""Version needs section '.gnu.version_r' contains 1 entry:
  0000: Version: 1  File: {name}  Cnt: 1
  0010: Name: V2 Flags: none Version: 3
"""
                    # A runtime outside this program's scope supplies nothing.
                    plan = LinkPlan(identity(requester), {}, [], {"libc.so.6": provider_abi(plain)})
                    for dependency in (True, False):
                        with self.assertRaisesRegex(ValueError, "missing interpreter.*__tls_get_addr@V2"):
                            plan.check_imports(Path("app"), requester, dependency=dependency)
                    plan.check_imports(Path("app"), requester.replace("GLOBAL DEFAULT UND", "WEAK DEFAULT UND"))
                    versioned = plain.replace("__tls_get_addr", "__tls_get_addr@@V2")
                    versioned += HEADER[HEADER.index("Version definition section"):].split("Version needs section")[0]
                    for valid in (plain, versioned):
                        plan._replace(interpreter=provider_abi(valid)).check_imports(Path("app"), requester)
                    for wrong, reason in [
                        (plain.replace("__tls_get_addr", "other"), "unresolved versioned interpreter"),
                        (plain.replace("FUNC GLOBAL", "OBJECT GLOBAL"), "incompatible versioned interpreter"),
                        (plain.replace("GLOBAL DEFAULT", "GLOBAL HIDDEN"), "unresolved versioned interpreter"),
                        (versioned.replace("@@V2", "@@V1"), "unresolved versioned interpreter"),
                        (versioned.replace("V2", "V3"), "missing version V2"),
                    ]:
                        with self.assertRaisesRegex(ValueError, reason):
                            plan._replace(interpreter=provider_abi(wrong)).check_imports(Path("app"), requester)

    def test_arm_interpreter_request_uses_first_matching_definition(self):
        machine = "AArch64"
        alias = INTERPRETER_ALIASES[machine]
        consumer = self.table("libc.so.6", alias, machine=machine,
                              symbol="OBJECT GLOBAL DEFAULT UND __stack_chk_guard@GLIBC_2.17 (4)")
        consumer += f"""Version needs section '.gnu.version_r' contains 1 entry:
  0000: Version: 1  File: {alias}  Cnt: 1
  0010: Name: GLIBC_2.17 Flags: none Version: 4
"""
        runtime = self.table(machine=machine, definition="OBJECT GLOBAL DEFAULT 1 __stack_chk_guard@@GLIBC_2.17")
        loader = self.table(machine=machine, definition="FUNC GLOBAL DEFAULT 1 __tls_get_addr")
        plan = LinkPlan(identity(consumer), {}, [], {"libc.so.6": provider_abi(runtime)}, provider_abi(loader))
        plan.check_imports(Path("app"), consumer)
        with self.assertRaisesRegex(ValueError, "unresolved versioned interpreter import __stack_chk_guard"):
            plan._replace(abis={"libc.so.6": provider_abi(runtime.replace("2.17", "2.18"))}).check_imports(
                Path("app"), consumer)
        # A later compatible export cannot rescue an earlier incompatible one.
        bad = runtime.replace("OBJECT GLOBAL", "FUNC GLOBAL")
        good = loader.replace("FUNC GLOBAL DEFAULT 1 __tls_get_addr", "OBJECT GLOBAL DEFAULT 1 __stack_chk_guard")
        conflicted = plan._replace(abis={"libc.so.6": provider_abi(bad)}, interpreter=provider_abi(good))
        with self.assertRaisesRegex(ValueError, "libc.so.6: incompatible versioned interpreter"):
            conflicted.check_imports(Path("app"), consumer)

    def test_native_loader_versioned_exports(self):
        libc = next(Path(line.split()[-1]) for line in Path("/proc/self/maps").read_text().splitlines()
                    if line.endswith("/libc.so.6"))
        self.check_loader_exports(libc.parent)

    def test_aarch64_loader_versioned_exports(self):
        self.check_loader_exports(Path("/usr/aarch64-linux-gnu/lib"))

    def check_loader_exports(self, directory):
        # Inspect the distro pair as a control. Neither the loader nor its
        # consumer is run, even when the target is native to this machine.
        consumer = directory / "libmemusage.so"
        if not consumer.is_file():
            self.skipTest(f"missing {consumer}")
        table = read_library(consumer)[1]
        target = identity(table)
        alias = INTERPRETER_ALIASES[target[2]]
        loader = directory / alias
        if not loader.is_file() or alias not in dynamic(table, consumer)[0]:
            self.skipTest(f"requires libmemusage with a dependency on {alias}")
        expected = {"ld-linux-x86-64.so.2": "__tls_get_addr@GLIBC_2.3",
                    "ld-linux-aarch64.so.1": "__stack_chk_guard@GLIBC_2.17"}[alias]
        if f"UND {expected} " not in table:
            self.skipTest(f"requires a reference to {expected}")
        loader_table = read_library(loader)[1]
        abi = provider_abi(loader_table)
        runtime = provider_abi(read_library(directory / "libc.so.6")[1])
        plan = LinkPlan(target, {}, [], {"libc.so.6": runtime}, abi)
        plan.check_imports(consumer, table)
        # Both glibc and libmemusage have PT_TLS. The interpreter is
        # already mapped and only contributes symbols to the lookup.
        scope, = startup_scopes({consumer: table}, {}, plan.abis, abi)
        self.assertEqual(scope.static_tls_modules, 2)
        with self.assertRaisesRegex(ValueError, "missing interpreter for " + re.escape(expected)):
            plan._replace(interpreter=None).check_imports(consumer, table)
        # Rename only that export in the readelf input. Its version node,
        # ordinal, binding and the other definitions must stay unchanged.
        symbol = expected.partition("@")[0]
        changed = provider_abi(loader_table.replace(symbol + "@", "renamed@"))
        self.assertEqual(changed.versions, abi.versions)
        self.assertEqual(len(changed.symbols), len(abi.symbols))
        with self.assertRaisesRegex(ValueError, "unresolved versioned interpreter import " + re.escape(expected)):
            plan._replace(interpreter=changed).check_imports(consumer, table)

    def test_real_versioned_interpreter_request_without_loader(self):
        libc = next(Path(line.split()[-1]) for line in Path("/proc/self/maps").read_text().splitlines()
                    if line.endswith("/libc.so.6"))
        consumer = libc.with_name("libselinux.so.1")
        provider = libc.with_name("libpcre2-8.so.0")
        if not (consumer.is_file() and provider.is_file()):
            self.skipTest("requires distro libselinux and PCRE2")
        table = read_library(consumer)[1]
        alias = INTERPRETER_ALIASES[identity(table)[2]]
        if not re.search(r"UND\s+__tls_get_addr@GLIBC_2\.3 ", table) or alias not in dynamic(table, consumer)[0]:
            self.skipTest("requires a versioned __tls_get_addr request")
        run = subprocess.run([sys.executable, "-B", Path(__file__).with_name("audit_abi_exports.py"),
                              "--frankenos-runtime", libc, "--consumer", consumer, "--consumer", provider],
                             capture_output=True, text=True, timeout=30)
        self.assertEqual(run.returncode, 3, run.stderr or run.stdout)
        try:
            requester, supplied = json.loads(run.stdout)["consumers"]
        except json.JSONDecodeError as error:
            self.fail(f"invalid audit response: {error}, stderr={run.stderr!r}")
        self.assertFalse(supplied["blocked"])
        self.assertEqual(requester["companion_errors"], [f"{alias}: missing interpreter for __tls_get_addr@GLIBC_2.3"])

    def test_real_image_with_a_substituted_unversioned_library(self):
        # Distro files are controls only. Never run either DSO.
        libc = next(Path(line.split()[-1]) for line in Path("/proc/self/maps").read_text().splitlines()
                    if line.endswith("/libc.so.6"))
        # Exercise PCRE2 independently of libselinux's loader dependency.
        consumer = libc.with_name("libpcre2-posix.so.3")
        provider = libc.with_name("libpcre2-8.so.0")
        substitute = libc.parent / "gconv/UTF-16.so"
        if not all(path.is_file() for path in (consumer, provider, substitute)):
            self.skipTest("requires distro PCRE2, its POSIX wrapper and gconv")
        table = read_library(consumer)[1]
        if (provider.name not in dynamic(table, consumer)[0] or
                not re.search(r"UND\s+pcre2_match_8$", table, re.M) or
                dynamic(read_library(substitute)[1], substitute)[1]):
            self.skipTest("requires an unversioned PCRE2 consumer and SONAME-less gconv")
        wrong = Path(tempfile.mkdtemp(prefix="abi-symbols-")) / provider.name
        wrong.symlink_to(substitute)
        for candidate, status in ((provider, 0), (wrong, 3)):
            run = subprocess.run([sys.executable, "-B", Path(__file__).with_name("audit_abi_exports.py"),
                                  "--frankenos-runtime", libc, "--consumer", consumer, "--consumer", candidate],
                                 capture_output=True, text=True, timeout=30)
            self.assertEqual(run.returncode, status, run.stderr or run.stdout)
            try:
                requester, supplied = json.loads(run.stdout)["consumers"]
            except json.JSONDecodeError as error:
                self.fail(f"invalid audit response for {candidate}: {error}, stderr={run.stderr!r}")
            self.assertFalse(supplied["blocked"])
            self.assertEqual(requester["blocked"], bool(status))
            if status:
                self.assertIn(f"unresolved unversioned import pcre2_match_8 in {consumer}",
                              requester["companion_errors"])


class ImageDependencies(unittest.TestCase):
    def test_program_verdict_includes_missing_transitive_providers(self):
        # Inspect ordinary distro binaries as controls without executing them.
        libc = next(Path(line.split()[-1]) for line in Path("/proc/self/maps").read_text().splitlines()
                    if line.endswith("/libc.so.6"))
        app, other = Path("/usr/bin/file"), Path("/usr/bin/getent")
        module = libc.with_name("libmagic.so.1")
        if not all(path.is_file() for path in (app, other, module)):
            self.skipTest("requires file, getent and libmagic")

        def needed(path):
            return set(dynamic(read_library(path)[1], path)[0]) - {"libc.so.6"}

        missing = needed(module)
        if needed(app) != {module.name} or needed(other) or not missing:
            self.skipTest("requires separate file and getent dependency graphs")
        providers = [libc.with_name(name) for name in sorted(missing)]
        if any(not path.is_file() or needed(path) for path in providers):
            self.skipTest("requires libmagic dependencies with only libc imports")

        def inspect(paths, expected):
            cmd = [sys.executable, "-B", Path(__file__).with_name("audit_abi_exports.py"),
                   "--frankenos-runtime", libc]
            for path in paths:
                cmd.extend(["--consumer", path])
            run = subprocess.run(cmd, capture_output=True, timeout=30)
            self.assertEqual(run.returncode, expected, run.stderr or run.stdout)
            try:
                result = json.loads(run.stdout)
            except json.JSONDecodeError as error:
                self.fail(f"invalid audit response for {paths}: {error}, stderr={run.stderr!r}")
            direct = {Path(row["path"]): row for row in result["consumers"]}
            self.assertFalse(direct[app]["blocked"])
            self.assertEqual(result["blocked"], expected == 3)
            scopes = {Path(row["root"]): row for row in result["startup_scopes"]}
            self.assertEqual(set(scopes), {app, other})
            self.assertEqual(scopes[other]["members"], [str(other)])
            self.assertFalse(scopes[other]["blocked"])
            return scopes[app]

        incomplete = inspect([app, other, module], 3)
        self.assertTrue(incomplete["blocked"])
        self.assertIsNone(incomplete["static_tls_modules"])
        self.assertEqual(incomplete["members"], [str(app), str(module)])
        blocker, = incomplete["blockers"]
        self.assertEqual(blocker["path"], str(module))
        self.assertEqual(set(blocker["companion_errors"]), {f"missing image provider {s}" for s in missing})
        for absent in providers:
            with self.subTest(absent=absent.name):
                supplied = [path for path in providers if path != absent]
                partial = inspect([module, *supplied, app, other], 3)
                self.assertTrue(partial["blocked"])
                blocker, = partial["blockers"]
                self.assertEqual(blocker["path"], str(module))
                self.assertEqual(blocker["companion_errors"], [f"missing image provider {absent.name}"])
        complete = inspect([*providers, module, other, app], 0)
        self.assertFalse(complete["blocked"])
        self.assertEqual(complete["blockers"], [])
        self.assertEqual(set(map(Path, complete["members"])), {app, module, *providers})

    def test_native_unversioned_dependencies(self):
        self.check_dependencies("gcc")

    @unittest.skipUnless(shutil.which("aarch64-linux-gnu-gcc"), "AArch64 cross compiler")
    def test_arm_unversioned_dependencies(self):
        self.check_dependencies("aarch64-linux-gnu-gcc")

    def check_dependencies(self, cc):
        work = Path(tempfile.mkdtemp(prefix="abi-needed-"))

        def link(filename, code, *flags, pie=False):
            output = work / filename
            kind = ["-pie", "-Wl,-e,entry"] if pie else ["-shared"]
            subprocess.run([cc, "-nostdlib", "-fPIC", *kind, "-o", output, "-x", "c", "-",
                            f"-L{work}", "-Wl,--no-as-needed", *flags],
                           input=code, text=True, timeout=30, check=True)
            return output

        # A constructor-only dependency has neither a version need nor an
        # imported symbol to reveal its absence. Never execute these objects.
        runtime = link("runtime.so", "int api(void) { return 1; }")
        leaf = link("libinit.so", "static void __attribute__((constructor)) init(void) {}")
        module = link("component.so.2.1", "int query(void) { return 42; }",
                      "-Wl,-soname,component.so.2", "-l:libinit.so")
        program = link("app", "extern int query(void); int entry(void) { return query(); }",
                       "-l:component.so.2.1", "-Wl,-rpath-link," + str(work), pie=True)
        impostor = link("component.so.2", "int query(void) { return 42; }", "-Wl,-soname,other.so")
        duplicate = link("duplicate.so", "int query(void) { return 0; }", "-Wl,-soname,component.so.2")
        for path, name in ((program, "component.so.2"), (module, "libinit.so")):
            table = read_library(path)[1]
            self.assertEqual(dynamic(table, path)[0], [name])
            self.assertEqual(version_needs(table), {})

        def audit(*paths, expected, with_runtime=True):
            cmd = [sys.executable, "-B", Path(__file__).with_name("audit_abi_exports.py")]
            if with_runtime:
                cmd.extend(["--frankenos-runtime", runtime])
            for path in paths:
                cmd.extend(["--consumer", path])
            run = subprocess.run(cmd, text=True, capture_output=True, timeout=30)
            self.assertEqual(run.returncode, expected, run.stderr or run.stdout)
            if expected == 2:
                self.assertIn("duplicate or substituted image provider component.so.2", run.stderr)
                return
            try:
                return {Path(row["path"]): row for row in json.loads(run.stdout)["consumers"]}
            except json.JSONDecodeError as error:
                self.fail(f"invalid audit response: {error}")

        self.assertFalse(audit(program, expected=0, with_runtime=False)[program]["blocked"])
        for extra in ([], [impostor, leaf]):
            rows = audit(program, *extra, expected=3)
            self.assertEqual(rows[program]["companion_errors"], ["missing image provider component.so.2"])
        # A PIE also has ELF type DYN. Its filename cannot fill a DSO slot.
        disguised = work / "bin" / leaf.name
        disguised.parent.mkdir()
        shutil.copyfile(program, disguised)
        for extra in ([], [disguised]):
            rows = audit(program, module, *extra, expected=3)
            self.assertFalse(rows[program]["blocked"])
            self.assertEqual(rows[module]["companion_errors"], ["missing image provider libinit.so"])
        for order in ((program, module, leaf), (leaf, module, program)):
            rows = audit(*order, expected=0)
            self.assertEqual(set(rows), set(order))
            self.assertFalse(any(row["blocked"] for row in rows.values()))
        audit(program, module, leaf, duplicate, expected=2)

    def test_weak_version_does_not_make_a_dependency_optional(self):
        table = HEADER.replace("  Class: ELF64", "  Class: ELF64\n  Data: 2's complement, little endian")
        table = table.replace("  0000: Name: V2 Flags: none Version: 2", """  0000: Version: 1  File: plugin.so  Cnt: 1
  0x0010: Name: V2 Flags: WEAK Version: 2
  0x0001 (NEEDED) Shared library: [plugin.so]""")
        target = identity(table)
        self.assertEqual(companion_errors(table, target, {}), ["missing image provider plugin.so"])
        unversioned = provider_abi(table)._replace(versions=set())
        self.assertEqual(companion_errors(table, target, {"plugin.so": unversioned}), [])

    def test_only_dynamic_tags_supply_names(self):
        table = """  0x01 (NEEDED) Shared library: [module[2].so]
  0x01 (NEEDED) Shared library: [libinit.so]
  0x0e (SONAME) Library soname: [application.so]
   3: 1000 8 FUNC GLOBAL DEFAULT 1 (NEEDED)[other.so]
   4: 2000 9 FUNC GLOBAL DEFAULT 1 (SONAME)[other.so]"""
        self.assertEqual(dynamic(table, "consumer"), (["module[2].so", "libinit.so"], ["application.so"]))


if __name__ == "__main__":
    unittest.main()
