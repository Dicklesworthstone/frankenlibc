"""Regression controls for the release ABI drift gate."""

import unittest

from audit_abi_exports import Export, compare, expected_exports, exports, parse_elf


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


class AbiAudit(unittest.TestCase):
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

    def test_duplicate_truncated_and_malformed_rows_fail(self):
        for text in (HEADER.replace("convert@V1", "convert@@V2"),
                     HEADER.replace("6 entries", "7 entries"),
                     HEADER.replace("convert@V1", "convert@@@V1")):
            with self.assertRaises(ValueError):
                parse_elf(text)

    def test_profile_boundaries(self):
        for arch in ("x86_64", "aarch64"):
            interpose, _ = expected_exports(arch, "interpose")
            replace, _ = expected_exports(arch, "standalone-replace")
            for name in ("spawn_valid_fd", "wcsstr_fused", "fd_decimal_into", "x2y2m1_f128"):
                self.assertNotIn(Export(name), interpose)
            for name in ("wcsstr", "freopen", "posix_spawn_file_actions_addclose"):
                self.assertIn(Export(name), interpose)
            self.assertIn(Export("_Unwind_GetIPInfo", "GCC_4.2.0", True), replace)
            self.assertIn(Export("errno", "GLIBC_2.2.5", True, "TLS"), replace)
            self.assertFalse(any(key.name in {"errno", "__tls_get_addr", "_Unwind_GetIPInfo"}
                                 for key in interpose))
            key = Export("_thread_db___nptl_nthreads", kind="OBJECT")
            self.assertTrue(compare({key: 4}, set(), {key: interpose[key]}))
            self.assertEqual(compare({key: 8}, set(), {key: interpose[key]}), [])
            if arch == "x86_64":
                self.assertIn(Export("fromfpf128", "GLIBC_2.26"), interpose)
                self.assertIn(Export("fromfpf128", "GLIBC_2.43", True), interpose)
                self.assertIn(Export("__eqtf2", "GCC_4.3.0", True), replace)
            else:
                self.assertIn(Export("fromfpf128"), interpose)
                self.assertIn(Export("__eqtf2", "GCC_3.0"), replace)
                self.assertIn(Export("__unordtf2", "GCC_4.5.0"), replace)

    def test_attribute_cannot_cross_function_body(self):
        lines = [
            "#[cfg_attr(", "    not(debug_assertions),", "    unsafe(no_mangle)", ")]",
            "/// Helper", "unsafe fn helper() {}", "#[inline] // no_mangle belongs above",
            'pub extern "C-unwind" fn api() {}',
        ]
        self.assertTrue(exports(lines, 5))
        self.assertFalse(exports(lines, 7))


if __name__ == "__main__":
    unittest.main()
