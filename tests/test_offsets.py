from __future__ import annotations

import struct
import unittest

from jlf_php2shell.offsets import OffsetError, build_custom_profile_json, extract_offsets_from_bytes


def build_elf(with_symtab: bool) -> bytes:
    strs = b"\x00zval_ptr_dtor\x00zif_system\x00"
    sym_dtor = struct.pack("<IBBHQQ", 1, 0x12, 0, 1, 0x60000, 32)
    sym_sys = struct.pack("<IBBHQQ", 15, 0x12, 0, 1, 0x22000, 32)
    dynsym = sym_dtor
    rodata = b"\x00msystem\x00passthru\x00"

    order = [".text", ".rodata", ".data.rel.ro", ".dynsym", ".dynstr"]
    if with_symtab:
        order += [".symtab", ".symstr"]
    order += [".shstrtab"]
    sizes = {
        ".text": 0x400, ".rodata": len(rodata), ".data.rel.ro": 80,
        ".dynsym": len(dynsym), ".dynstr": len(strs),
        ".symtab": len(dynsym + sym_sys), ".symstr": len(strs), ".shstrtab": 0,
    }
    shstr = b"\x00" + b"".join(n.encode() + b"\x00" for n in order)
    sizes[".shstrtab"] = len(shstr)

    offs = {}
    cur = 0x1000
    for name in order:
        cur = (cur + 7) & ~7
        offs[name] = cur
        cur += sizes[name]
    shoff = (cur + 7) & ~7
    total = shoff + (len(order) + 1) * 64

    # vaddr == file offset (single PT_LOAD from 0 with vaddr=0).
    text_va = offs[".text"]
    zif_sys_real = text_va + 0x80
    sys_str_va = offs[".rodata"] + 2
    pas_str_va = offs[".rodata"] + 9
    entry = struct.pack("<QQQII", sys_str_va, zif_sys_real, 0x100, 2, 0)
    entry += struct.pack("<QQQII", pas_str_va, zif_sys_real + 0x10, 0x100, 2, 0)
    data_rel_ro = b"\x00" * 16 + entry

    sym_sys_real = struct.pack("<IBBHQQ", 15, 0x12, 0, 1, zif_sys_real, 32)

    blobs = {
        ".text": b"\x90" * 0x400,
        ".rodata": rodata,
        ".data.rel.ro": data_rel_ro,
        ".dynsym": sym_dtor,
        ".dynstr": strs,
        ".symtab": sym_dtor + sym_sys_real,
        ".symstr": strs,
        ".shstrtab": shstr,
    }

    image = bytearray(total)
    image[:64] = struct.pack("<16sHHIQQQIHHHHHH", b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 8, 3, 62, 1, 0, 64, shoff, 0, 64, 56, 1, 64, len(order) + 1, order.index(".shstrtab") + 1)
    image[64:64 + 56] = struct.pack("<IIQQQQQQ", 1, 6, 0, 0, 0, total, total, 0x1000)
    for name in order:
        blob = blobs[name]
        image[offs[name]:offs[name] + len(blob)] = blob

    types = {".text": 1, ".rodata": 1, ".data.rel.ro": 1, ".dynsym": 2, ".dynstr": 3, ".symtab": 2, ".symstr": 3, ".shstrtab": 3}
    flags = {".text": 6, ".rodata": 2, ".data.rel.ro": 3, ".dynsym": 2, ".dynstr": 2, ".symtab": 2, ".symstr": 2, ".shstrtab": 2}

    def sh_name(s: str) -> int:
        return shstr.index(s.encode() + b"\x00")

    entries = [struct.pack("<IIQQQQIIQQ", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)]
    for name in order:
        link, entsize = 0, 0
        if name == ".dynsym":
            link, entsize = order.index(".dynstr") + 1, 24
        elif name == ".symtab":
            link, entsize = order.index(".symstr") + 1, 24
        entries.append(struct.pack("<IIQQQQIIQQ", sh_name(name), types[name], flags[name], offs[name], offs[name], len(blobs[name]), link, 0, 8, entsize))
    for i, e in enumerate(entries):
        image[shoff + i * 64:shoff + (i + 1) * 64] = e
    return bytes(image), zif_sys_real


class TestOffsetsExtractor(unittest.TestCase):
    def test_stripped_entry_table_and_dynsym_extraction(self) -> None:
        raw, zif_sys = build_elf(with_symtab=False)
        out = extract_offsets_from_bytes(raw)
        self.assertEqual(out["zval_ptr_dtor_int"], 0x60000)
        self.assertEqual(out["zif_system_int"], zif_sys)

    def test_symtab_direct_lookup(self) -> None:
        raw, zif_sys = build_elf(with_symtab=True)
        out = extract_offsets_from_bytes(raw)
        self.assertEqual(out["zif_system_int"], zif_sys)
        self.assertEqual(out["methods"]["zif_system"], ".symtab")

    def test_invalid_file_raises_offset_error(self) -> None:
        with self.assertRaises(OffsetError):
            extract_offsets_from_bytes(b"not an elf")

    def test_custom_profile_json_has_calibration_warning(self) -> None:
        info = {"zval_ptr_dtor": "0x60000", "zif_system": "0x22000", "sha256": "abc"}
        prof = build_custom_profile_json(name="x", php_version="8.2.31", lib_offsets=info)
        self.assertEqual(prof["dtor_offset"], "0x60000")
        self.assertIn("MUST be calibrated", prof["calibration_note"])


if __name__ == "__main__":
    unittest.main()
