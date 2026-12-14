#!/usr/bin/env python3
"""Offline compatibility check for HaloSimulation_tag_release.dll.

This intentionally uses only the Python standard library so it can run before
launching the game or loading any UE4SS hooks.
"""

from __future__ import annotations

import argparse
import hashlib
import struct
from dataclasses import dataclass
from pathlib import Path


IMAGE_SCN_MEM_EXECUTE = 0x20000000


@dataclass(frozen=True)
class Signature:
    name: str
    expected_rva: int
    pattern: bytes


SIGNATURES = (
    Signature("get_weapon_by_slot", 0x604FC0, bytes.fromhex("48 89 5C 24 08 48 89 74 24 10 57 48 83 EC 20 65 48 8B 04 25 58 00 00 00 44 8B 05 51 D7 76 00 48")),
    Signature("find_unused_slot", 0x6052B0, bytes.fromhex("48 89 5C 24 08 57 48 83 EC 20 65 48 8B 04 25 58 00 00 00 8B 15 67 D4 76 00 8B F9 48 8B 1C D0 B8")),
    Signature("inventory_admit_item", 0x609BC0, bytes.fromhex("48 89 5C 24 10 55 56 57 41 54 41 55 41 56 41 57 48 8D 6C 24 D9 48 81 EC B0 00 00 00 44 8B 0D 4D")),
    Signature("cycle_valid_slot", 0x60B790, bytes.fromhex("48 89 5C 24 18 89 54 24 10 89 4C 24 08 55 56 57 41 54 41 55 41 56 41 57 48 83 EC 30 65 48 8B 04")),
    Signature("active_weapon_slot", 0x6121A0, bytes.fromhex("48 89 5C 24 10 48 89 6C 24 18 57 41 54 41 55 41 56 41 57 48 83 EC 20 8B 15 73 05 76 00 65 48 8B")),
    Signature("assign_remove_slot", 0x60C9B0, bytes.fromhex("40 53 55 56 57 41 54 41 55 41 56 41 57 48 83 EC 28 44 8B 15 68 5D 76 00 41 8B E9 65 48 8B 04 25")),
)


def read_pe(path: Path) -> tuple[bytes, int, int, list[tuple[int, bytes]]]:
    data = path.read_bytes()
    if data[:2] != b"MZ":
        raise ValueError("not a PE file (missing MZ header)")
    pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe_offset : pe_offset + 4] != b"PE\0\0":
        raise ValueError("not a PE file (missing PE signature)")

    coff = pe_offset + 4
    section_count = struct.unpack_from("<H", data, coff + 2)[0]
    timestamp = struct.unpack_from("<I", data, coff + 4)[0]
    optional_size = struct.unpack_from("<H", data, coff + 16)[0]
    optional = coff + 20
    magic = struct.unpack_from("<H", data, optional)[0]
    if magic != 0x20B:
        raise ValueError(f"expected PE32+, found optional-header magic 0x{magic:X}")
    image_size = struct.unpack_from("<I", data, optional + 56)[0]

    sections: list[tuple[int, bytes]] = []
    section_table = optional + optional_size
    for index in range(section_count):
        entry = section_table + index * 40
        virtual_address = struct.unpack_from("<I", data, entry + 12)[0]
        raw_size = struct.unpack_from("<I", data, entry + 16)[0]
        raw_offset = struct.unpack_from("<I", data, entry + 20)[0]
        characteristics = struct.unpack_from("<I", data, entry + 36)[0]
        if characteristics & IMAGE_SCN_MEM_EXECUTE:
            sections.append((virtual_address, data[raw_offset : raw_offset + raw_size]))
    return data, timestamp, image_size, sections


def find_all(sections: list[tuple[int, bytes]], pattern: bytes) -> list[int]:
    matches: list[int] = []
    for section_rva, section in sections:
        start = 0
        while True:
            offset = section.find(pattern, start)
            if offset < 0:
                break
            matches.append(section_rva + offset)
            start = offset + 1
    return matches


def bytes_at_rva(sections: list[tuple[int, bytes]], rva: int, size: int) -> bytes:
    for section_rva, section in sections:
        offset = rva - section_rva
        if 0 <= offset and offset + size <= len(section):
            return section[offset : offset + size]
    return b""


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("dll", type=Path, help="path to HaloSimulation_tag_release.dll")
    args = parser.parse_args()

    data, timestamp, image_size, executable_sections = read_pe(args.dll)
    digest = hashlib.sha256(data).hexdigest()
    print(f"file: {args.dll}")
    print(f"size: 0x{len(data):X}")
    print(f"image_size: 0x{image_size:X}")
    print(f"timestamp: 0x{timestamp:X}")
    print(f"sha256: {digest}")

    compatible = True
    for signature in SIGNATURES:
        matches = find_all(executable_sections, signature.pattern)
        fixed_match = signature.expected_rva in matches
        compatible &= fixed_match
        unique_length = None
        for length in range(len(signature.pattern), 129):
            candidate = bytes_at_rva(executable_sections, signature.expected_rva, length)
            if len(candidate) == length and len(find_all(executable_sections, candidate)) == 1:
                unique_length = length
                break
        locations = ", ".join(f"0x{rva:X}" for rva in matches[:5]) or "none"
        if len(matches) > 5:
            locations += ", ..."
        print(
            f"{signature.name}: fixed={'MATCH' if fixed_match else 'MISMATCH'} "
            f"short_matches={len(matches)} sample={locations} "
            f"unique_prefix={unique_length or 'none'}"
        )

    print("result: COMPATIBLE" if compatible else "result: INCOMPATIBLE")
    return 0 if compatible else 1


if __name__ == "__main__":
    raise SystemExit(main())
