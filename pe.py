from __future__ import annotations
import argparse
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional
try:
    import pefile
except ImportError:
    print("Missing dependency: pefile. Install with: pip install pefile", file=sys.stderr)
    raise SystemExit(2)
try:
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_MODE_64
    CAPSTONE_AVAILABLE = True
except ImportError:
    CAPSTONE_AVAILABLE = False
try:
    import yara
    YARA_AVAILABLE = True
except ImportError:
    YARA_AVAILABLE = False
VERSION = "1......0lolololol"
BUILTIN_YARA_RULES = r'''
rule PE_Suspicious_Process_Injection_APIs
{
    strings:
        $a = "CreateRemoteThread" ascii wide
        $b = "WriteProcessMemory" ascii wide
        $c = "VirtualAllocEx" ascii wide
        $d = "NtWriteVirtualMemory" ascii wide
    condition:
        2 of them
}
rule PE_Suspicious_Credential_Access_Strings
{
    strings:
        $a = "lsass.exe" ascii wide nocase
        $b = "MiniDumpWriteDump" ascii wide
        $c = "LogonUserA" ascii wide
        $d = "sekurlsa" ascii wide nocase
    condition:
        2 of them
}
rule PE_Possible_Ransomware_Notes
{
    strings:
        $a = "YOUR FILES HAVE BEEN ENCRYPTED" ascii wide nocase
        $b = "decrypt your files" ascii wide nocase
        $c = "bitcoin" ascii wide nocase
    condition:
        2 of them
}
rule PE_Possible_Persistence_Commands
{
    strings:
        $a = "CurrentVersion\\Run" ascii wide
        $b = "schtasks" ascii wide nocase
        $c = "sc create" ascii wide nocase
    condition:
        2 of them
}
'''
API_CATEGORIES = {
    "Process / Thread": {
        "CreateProcessA", "CreateProcessW", "CreateProcessAsUserA", "CreateProcessAsUserW",
        "OpenProcess", "TerminateProcess", "CreateThread", "CreateRemoteThread",
        "OpenThread", "SuspendThread", "ResumeThread", "ExitProcess", "ExitThread",
    },
    "Memory / Injection indicators": {
        "VirtualAlloc", "VirtualAllocEx", "VirtualProtect", "VirtualProtectEx",
        "WriteProcessMemory", "ReadProcessMemory", "NtWriteVirtualMemory",
        "NtAllocateVirtualMemory", "NtProtectVirtualMemory", "MapViewOfFile",
        "UnmapViewOfFile", "CreateFileMappingA", "CreateFileMappingW",
    },
    "Dynamic loading": {
        "LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW",
        "GetProcAddress", "LdrLoadDll", "FreeLibrary",
    },
    "Registry": {
        "RegOpenKeyExA", "RegOpenKeyExW", "RegSetValueExA", "RegSetValueExW",
        "RegCreateKeyExA", "RegDeleteKeyA", "RegDeleteKeyW",
    },
    "Network": {
        "InternetOpenA", "InternetOpenW", "InternetConnectA", "InternetConnectW",
        "InternetReadFile", "HttpSendRequestA", "HttpSendRequestW",
        "WinHttpOpen", "WinHttpConnect", "WinHttpSendRequest",
        "WSAStartup", "socket", "connect", "send", "recv",
        "URLDownloadToFileA", "URLDownloadToFileW",
    },
    "Cryptography": {
        "CryptAcquireContextA", "CryptAcquireContextW", "CryptEncrypt",
        "CryptDecrypt", "BCryptEncrypt", "BCryptDecrypt", "BCryptGenRandom",
        "CryptUnprotectData", "CryptProtectData",
    },
    "Service / Persistence": {
        "OpenSCManagerA", "OpenSCManagerW", "CreateServiceA", "CreateServiceW",
        "StartServiceA", "StartServiceW", "ControlService",
    },
    "Debugging / Anti-analysis indicators": {
        "IsDebuggerPresent", "CheckRemoteDebuggerPresent", "OutputDebugStringA",
        "OutputDebugStringW", "NtQueryInformationProcess", "GetTickCount",
        "QueryPerformanceCounter",
    },
    "File system": {
        "CreateFileA", "CreateFileW", "ReadFile", "WriteFile", "DeleteFileA",
        "DeleteFileW", "MoveFileA", "MoveFileW", "CopyFileA", "CopyFileW",
    },
}
FILE_SIGNATURES = [
    ("ZIP archive", b"PK\x03\x04"),
    ("ZIP empty archive", b"PK\x05\x06"),
    ("GZIP", b"\x1f\x8b\x08"),
    ("7-Zip", b"7z\xbc\xaf\x27\x1c"),
    ("RAR", b"Rar!\x1a\x07"),
    ("XZ", b"\xfd7zXZ\x00"),
    ("BZIP2", b"BZh"),
    ("CAB", b"MSCF"),
    ("PDF", b"%PDF-"),
    ("PNG", b"\x89PNG\r\n\x1a\n"),
    ("JPEG", b"\xff\xd8\xff"),
    ("SQLite", b"SQLite format 3\x00"),
    ("OLE Compound File", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"),
    ("ELF", b"\x7fELF"),
    ("Windows PE/DOS header", b"MZ"),
]
def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
def hash_file(path: Path) -> Dict[str, str]:
    digests = {"md5": hashlib.md5(), "sha1": hashlib.sha1(), "sha256": hashlib.sha256()}
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            for digest in digests.values():
                digest.update(chunk)
    return {name: digest.hexdigest() for name, digest in digests.items()}
def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for value in data:
        counts[value] += 1
    import math
    length = len(data)
    return round(-sum((count / length) * math.log2(count / length)
                      for count in counts if count), 4)
def safe_decode(value: Any) -> str:
    if isinstance(value, bytes):
        return value.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
    return str(value)
def extract_strings(data: bytes) -> List[Dict[str, str]]:
    found: List[Dict[str, str]] = []
    for match in re.finditer(rb"[\x20-\x7e]{2,}", data):
        found.append({"type": "ASCII", "offset": hex(match.start()),
                      "value": match.group().decode("ascii", errors="replace")})
    for match in re.finditer(rb"(?:[\x20-\x7e]\x00){2,}", data):
        found.append({"type": "UTF-16LE", "offset": hex(match.start()),
                      "value": match.group().decode("utf-16le", errors="replace")})
    found.sort(key=lambda item: int(item["offset"], 16))
    return found
def classify_api(api_name: str) -> List[str]:
    categories = [category for category, names in API_CATEGORIES.items() if api_name in names]
    return categories or ["Unclassified"]
def analyze_imports(pe: pefile.PE) -> Dict[str, Any]:
    imports: List[Dict[str, Any]] = []
    dll_summary: Dict[str, int] = {}
    category_summary: Dict[str, int] = {}
    indicators = []
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
        dll = safe_decode(entry.dll)
        dll_summary[dll] = 0
        for imp in entry.imports:
            api = safe_decode(imp.name) if imp.name else f"Ordinal_{imp.ordinal}"
            categories = classify_api(api)
            imports.append({
                "dll": dll, "api": api, "ordinal": imp.ordinal,
                "iat_address": hex(imp.address), "categories": categories,
            })
            dll_summary[dll] += 1
            for category in categories:
                category_summary[category] = category_summary.get(category, 0) + 1
            if any(c in categories for c in (
                "Memory / Injection indicators", "Debugging / Anti-analysis indicators"
            )):
                indicators.append(api)
    return {
        "total": len(imports), "dll_count": len(dll_summary),
        "dll_summary": dll_summary, "category_summary": category_summary,
        "potentially_relevant_api_names": sorted(set(indicators)),
        "items": imports,
        "interpretation": (
            "API categories are investigative indicators only. Imports do not prove "
            "that a function is called, nor that the file is malicious."
        ),
    }
def analyze_sections(pe: pefile.PE) -> List[Dict[str, Any]]:
    result = []
    for section in pe.sections:
        flags = section.Characteristics
        name = safe_decode(section.Name).rstrip("\x00")
        section_entropy = section.get_entropy()
        item = {
            "name": name,
            "virtual_address": hex(section.VirtualAddress),
            "virtual_size": section.Misc_VirtualSize,
            "raw_offset": hex(section.PointerToRawData),
            "raw_size": section.SizeOfRawData,
            "entropy": section_entropy,
            "read": bool(flags & 0x40000000),
            "write": bool(flags & 0x80000000),
            "execute": bool(flags & 0x20000000),
        }
        if name.lower() == ".rdata" and section_entropy >= 7.5:
            item["entropy_context"] = (
                "High .rdata entropy can be expected when compressed or bundled web assets "
                "(for example Electron/Tauri resources) are embedded. Correlate with framework "
                "fingerprints and resource/string findings; entropy alone is not suspicious."
            )
        result.append(item)
    return result
def analyze_exports(pe: pefile.PE) -> List[Dict[str, Any]]:
    exports = []
    directory = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
    if not directory:
        return exports
    for symbol in directory.symbols:
        exports.append({
            "name": safe_decode(symbol.name) if symbol.name else None,
            "ordinal": symbol.ordinal, "address_rva": hex(symbol.address),
        })
    return exports
def analyze_resources(pe: pefile.PE) -> List[Dict[str, Any]]:
    resources = []
    root = getattr(pe, "DIRECTORY_ENTRY_RESOURCE", None)
    if not root:
        return resources
    def walk(entries: Iterable[Any], parts: List[str], depth: int = 0) -> None:
        if depth > 32:  
            return
        for entry in entries:
            name = safe_decode(entry.name) if entry.name is not None else str(entry.id)
            current = parts + [name]
            if hasattr(entry, "directory") and entry.directory:
                walk(entry.directory.entries, current, depth + 1)
            elif hasattr(entry, "data") and entry.data:
                item = entry.data.struct
                resources.append({
                    "path": "/" + "/".join(current),
                    "size": item.Size, "rva": hex(item.OffsetToData),
                })
    walk(root.entries, [])
    return resources
def security_flags(pe: pefile.PE) -> Dict[str, bool]:
    chars = pe.OPTIONAL_HEADER.DllCharacteristics
    file_chars = pe.FILE_HEADER.Characteristics
    return {
        "ASLR": bool(chars & 0x0040),
        "DEP_NX": bool(chars & 0x0100),
        "HIGH_ENTROPY_VA": bool(chars & 0x0020),
        "NO_SEH": bool(chars & 0x0400),
        "CFG": bool(chars & 0x4000),
        "DYNAMIC_BASE": bool(chars & 0x0040),
        "IMAGE_FILE_DLL": bool(file_chars & 0x2000),
        "IMAGE_FILE_LARGE_ADDRESS_AWARE": bool(file_chars & 0x0020),
    }
def get_overlay_start(pe: pefile.PE, file_size: int) -> int:
    end = pe.OPTIONAL_HEADER.SizeOfHeaders
    for section in pe.sections:
        end = max(end, section.PointerToRawData + section.SizeOfRawData)
    return min(end, file_size)
def validate_embedded_pe(data: bytes, offset: int, file_offset: int,
                         container_section: Optional[str] = None,
                         next_candidate_offset: Optional[int] = None,
                         container_section_end: Optional[int] = None) -> Optional[Dict[str, Any]]:
    if offset < 0 or offset + 0x40 > len(data) or data[offset:offset + 2] != b"MZ":
        return None
    try:
        e_lfanew = struct.unpack_from("<I", data, offset + 0x3C)[0]
        if e_lfanew < 0x40 or e_lfanew > 0x100000:
            return None
        pe_pos = offset + e_lfanew
        if pe_pos + 24 > len(data) or data[pe_pos:pe_pos + 4] != b"PE\x00\x00":
            return None
        machine, section_count = struct.unpack_from("<HH", data, pe_pos + 4)
        optional_size = struct.unpack_from("<H", data, pe_pos + 20)[0]
        optional_pos = pe_pos + 24
        if section_count < 1 or section_count > 96 or optional_size < 64:
            return None
        if optional_pos + optional_size > len(data):
            return None
        magic = struct.unpack_from("<H", data, optional_pos)[0]
        if magic not in (0x10B, 0x20B):
            return None
        section_table = optional_pos + optional_size
        table_end = section_table + section_count * 40
        if table_end > len(data):
            return None
        size_of_headers = struct.unpack_from("<I", data, optional_pos + 60)[0]
        declared_end = max(size_of_headers, table_end - offset)
        section_ranges = []
        for n in range(section_count):
            row = section_table + n * 40
            raw_size, raw_ptr = struct.unpack_from("<II", data, row + 16)
            if raw_size and raw_ptr < 0x10000000:
                declared_end = max(declared_end, raw_ptr + raw_size)
                section_ranges.append({"raw_offset": raw_ptr, "raw_size": raw_size})
        pe_proper_size = min(max(declared_end, 0), len(data) - offset)
        bound = next_candidate_offset
        bound_label = "next_validated_embedded_pe"
        if bound is None and container_section_end is not None:
            bound = container_section_end
            bound_label = "container_section_end"
        if bound is None:
            bound = len(data)
            bound_label = "end_of_file"
        bound = min(max(bound, offset), len(data))
        trailing_bytes = max(0, bound - (offset + pe_proper_size))
        trailing_start = offset + pe_proper_size
        trailing_sample = data[trailing_start:trailing_start + 32]
        attribution = ("possibly_this_pe_overlay_anchored_by_next_pe"
                       if bound_label == "next_validated_embedded_pe" else "unknown_unanchored")
        return {
            "offset": hex(file_offset), "relative_offset": hex(offset),
            "pe_signature_offset": hex(file_offset + e_lfanew),
            "e_lfanew": hex(e_lfanew), "machine": hex(machine),
            "section_count": section_count, "optional_header_magic": hex(magic),
            "declared_image_size": pe_proper_size,
            "estimated_size": pe_proper_size,
            "trailing_data": {
                "bytes": trailing_bytes,
                "boundary": bound_label,
                "attribution": attribution,
                "first_bytes_hex": trailing_sample.hex(),
                "note": ("Trailing bytes may be this PE's own overlay and/or container data. "
                         "Inspect first_bytes_hex and the container context before attributing; "
                         "they are reported separately and are NOT part of estimated_size."),
            } if trailing_bytes else None,
            "container_section": container_section,
            "section_raw_ranges": section_ranges,
            "validated": True,
            "validation": "MZ, PE signature, COFF header, optional-header magic and section table bounds checked",
            "size_note": ("estimated_size covers the PE proper (headers + declared sections), which always "
                          "carves to a structurally valid image. Trailing/overlay bytes are reported under "
                          "trailing_data with their boundary; without a next validated PE anchor they cannot "
                          "be attributed structurally.")
        }
    except (IndexError, struct.error, OverflowError, ValueError):
        return None
def carve_embedded_pes_from_sections(pe: pefile.PE, data: bytes) -> List[Dict[str, Any]]:
    raw_hits = []
    seen = set()
    for section in pe.sections:
        start = int(section.PointerToRawData)
        end = min(len(data), start + int(section.SizeOfRawData))
        if start < 0 or start >= end:
            continue
        blob = data[start:end]
        section_name = safe_decode(section.Name).rstrip("\x00")
        cursor = 1
        while True:
            pos = blob.find(b"MZ", cursor)
            if pos < 0:
                break
            cursor = pos + 2
            absolute = start + pos
            if absolute in seen:
                continue
            candidate = validate_embedded_pe(data, absolute, absolute, section_name,
                                             container_section_end=end)
            if candidate:
                seen.add(absolute)
                raw_hits.append((absolute, section_name, end))
    raw_hits.sort(key=lambda item: item[0])
    carved = []
    for index, (absolute, section_name, sect_end) in enumerate(raw_hits):
        next_offset = raw_hits[index + 1][0] if index + 1 < len(raw_hits) else None
        candidate = validate_embedded_pe(data, absolute, absolute, section_name,
                                         next_offset, container_section_end=sect_end)
        if candidate:
            carved.append(candidate)
    return carved
def extract_carved_embedded_pes(path: Path, candidates: List[Dict[str, Any]],
                                output_dir: Path, data: Optional[bytes] = None) -> List[Dict[str, Any]]:
    raw = data if data is not None else path.read_bytes()
    output_dir.mkdir(parents=True, exist_ok=True)
    extracted = []
    for index, candidate in enumerate(candidates, 1):
        offset = int(candidate["offset"], 16)
        size = candidate.get("estimated_size")
        if not isinstance(size, int) or size <= 0 or offset + size > len(raw):
            extracted.append({"offset": candidate["offset"], "status": "not_extracted_invalid_size"})
            continue
        destination = output_dir / f"{path.stem}.embedded_pe_{index:03d}.exe"
        destination.write_bytes(raw[offset:offset + size])
        record = {"offset": candidate["offset"], "size": size,
                  "path": str(destination.resolve()), "status": "extracted",
                  "size_basis": "pe_proper_headers_and_sections"}
        trailing = candidate.get("trailing_data") or {}
        if isinstance(trailing, dict) and trailing.get("bytes"):
            tstart = offset + size
            tend = min(tstart + int(trailing["bytes"]), len(raw))
            if tend > tstart:
                tdest = output_dir / f"{path.stem}.embedded_pe_{index:03d}.trailing.bin"
                tdest.write_bytes(raw[tstart:tend])
                record["trailing"] = {
                    "bytes": tend - tstart, "path": str(tdest.resolve()),
                    "boundary": trailing.get("boundary"),
                    "note": ("Unattributed trailing data (possible overlay of this PE and/or "
                             "container data); kept separate from the PE executable."),
                }
        extracted.append(record)
    return extracted
def find_embedded_pe(data: bytes, base_offset: int = 0) -> List[Dict[str, Any]]:
    results = []
    cursor = 0
    while True:
        pos = data.find(b"MZ", cursor)
        if pos < 0:
            break
        cursor = pos + 2
        candidate = validate_embedded_pe(data, pos, base_offset + pos, "overlay")
        if candidate:
            results.append(candidate)
    return results
def scan_signatures(data: bytes, base_offset: int = 0) -> List[Dict[str, Any]]:
    matches = []
    for label, signature in FILE_SIGNATURES:
        cursor = 0
        while True:
            pos = data.find(signature, cursor)
            if pos < 0:
                break
            matches.append({
                "type": label, "offset": hex(base_offset + pos),
                "signature_hex": signature.hex(),
            })
            cursor = pos + 1
    return sorted(matches, key=lambda item: int(item["offset"], 16))
def inspect_overlay(path: Path, pe: pefile.PE, extract_dir: Optional[Path],
                    data: Optional[bytes] = None) -> Dict[str, Any]:
    raw = data if data is not None else path.read_bytes()
    start = get_overlay_start(pe, len(raw))
    overlay = raw[start:]
    if not overlay:
        return {"present": False, "offset": None, "size": 0}
    extracted_path = None
    if extract_dir is not None:
        extract_dir.mkdir(parents=True, exist_ok=True)
        destination = extract_dir / (path.name + ".overlay.bin")
        destination.write_bytes(overlay)
        extracted_path = str(destination.resolve())

    signatures = scan_signatures(overlay, start)
    compressed_types = {
        "ZIP archive", "ZIP empty archive", "GZIP", "7-Zip",
        "RAR", "XZ", "BZIP2", "CAB",
    }
    return {
        "present": True, "offset": hex(start), "size": len(overlay),
        "entropy": entropy(overlay), "sha256": sha256(overlay),
        "extracted_to": extracted_path,
        "file_signatures": signatures,
        "embedded_pe_files": find_embedded_pe(overlay, start),
        "compression_signatures": [x for x in signatures if x["type"] in compressed_types],
        "note": (
            "Signature hits identify byte patterns only. They do not guarantee that "
            "an archive is valid or that its contents have been extracted."
        ),
    }
def disassemble_executable_sections(pe: pefile.PE, limit: int = 0) -> Dict[str, Any]:
    if not CAPSTONE_AVAILABLE:
        return {
            "available": False,
            "error": "Capstone is not installed. Install with: pip install capstone",
            "instructions": [],
        }
    is_64 = pe.FILE_HEADER.Machine == 0x8664
    md = Cs(CS_ARCH_X86, CS_MODE_64 if is_64 else CS_MODE_32)
    md.detail = False
    md.skipdata = True  
    instructions: List[Dict[str, Any]] = []
    section_summaries = []
    total_calls = 0
    total_branches = 0
    total_decoded_bytes = 0
    truncated = False
    executable_sections = [
        s for s in pe.sections
        if s.Characteristics & 0x20000000 and s.SizeOfRawData > 0
    ]
    for section in executable_sections:
        code = section.get_data()
        va = pe.OPTIONAL_HEADER.ImageBase + section.VirtualAddress
        first_index = len(instructions)
        calls = 0
        branches = 0
        decoded_bytes = 0

        for insn in md.disasm(code, va):
            if limit and len(instructions) >= limit:
                truncated = True
                break
            file_offset = section.PointerToRawData + (insn.address - va)
            rva = insn.address - pe.OPTIONAL_HEADER.ImageBase
            mnemonic = insn.mnemonic.lower()
            if mnemonic.startswith("call") or mnemonic in {"bl", "blr"}:
                calls += 1
                total_calls += 1
            if mnemonic.startswith("j") or mnemonic in {"loop", "loope", "loopne"} or mnemonic.startswith("ret"):
                branches += 1
                total_branches += 1
            instructions.append({
                "address": hex(insn.address), "rva": hex(rva),
                "file_offset": hex(file_offset), "bytes": insn.bytes.hex(),
                "size": insn.size, "mnemonic": insn.mnemonic,
                "operands": insn.op_str,
            })
            decoded_bytes += insn.size
            total_decoded_bytes += insn.size
        section_summaries.append({
            "name": safe_decode(section.Name).rstrip("\x00"),
            "virtual_address": hex(section.VirtualAddress),
            "raw_offset": hex(section.PointerToRawData),
            "raw_size": section.SizeOfRawData,
            "instruction_count": len(instructions) - first_index,
            "decoded_bytes": decoded_bytes,
            "undecoded_or_data_bytes_estimate": max(0, len(code) - decoded_bytes),
            "call_count": calls, "branch_count": branches,
        })
        if truncated:
            break
    return {
        "available": True, "mode": "x86-64" if is_64 else "x86-32",
        "scope": "All executable PE sections, linear sweep",
        "instruction_limit": limit if limit else None,
        "truncated": truncated, "instruction_count": len(instructions),
        "decoded_bytes": total_decoded_bytes,
        "call_count": total_calls, "branch_count": total_branches,
        "sections": section_summaries, "instructions": instructions,
        "limitations": (
            "Linear-sweep disassembly covers executable section raw bytes. It can decode "
            "embedded data as instructions and does not prove reachability. It is not a "
            "complete control-flow graph or semantic reconstruction."
        ),
    }
def detect_packers(pe: pefile.PE) -> List[Dict[str, str]]:
    """Use PE section/layout evidence, never a loose UPX/MPRESS string hit."""
    known_names = {
        "UPX0": "UPX", "UPX1": "UPX", "UPX2": "UPX",
        ".aspack": "ASPack", ".adata": "ASPack",
        ".themida": "Themida", ".winlice": "Themida/WinLicense",
        ".vmp0": "VMProtect", ".vmp1": "VMProtect",
        ".enigma1": "Enigma Protector", ".enigma2": "Enigma Protector",
    }
    section_names = [safe_decode(sec.Name).rstrip("\x00") for sec in pe.sections]
    findings = []
    for marker, packer in known_names.items():
        matches = [name for name in section_names if name.lower() == marker.lower()]
        if matches:
            confidence = "high_section_pair_indicator" if packer == "UPX" and {"upx0", "upx1"}.issubset({n.lower() for n in section_names}) else "section_name_indicator"
            findings.append({"name": packer, "evidence": "Recognized PE section name(s): " + ", ".join(matches),
                             "confidence": confidence})
    structural = []
    for sec in pe.sections:
        name = safe_decode(sec.Name).rstrip("\x00")
        flags = sec.Characteristics
        try:
            ent = float(sec.get_entropy())
        except Exception:
            ent = 0.0
        if ent >= 7.4:
            structural.append(f"high entropy section {name} ({ent:.2f})")
        if (flags & 0x20000000) and (flags & 0x80000000):
            structural.append(f"executable+writable section {name}")
    if len(structural) >= 2 and not findings:
        findings.append({"name": "Possible packed/protected layout",
                         "evidence": "; ".join(structural[:6]),
                         "confidence": "low_structural_heuristic"})
    if not findings:
        findings.append({"name": "No known signature",
                         "evidence": "No corroborated packer section/layout indicators were found; this does not prove the file is unpacked.",
                         "confidence": "none"})
    return findings
def find_function_candidates(disassembly: Dict[str, Any], image_base: int) -> List[Dict[str, str]]:
    candidates = {}
    instructions = disassembly.get("instructions", [])
    for insn in instructions:
        mnemonic = insn.get("mnemonic", "").lower()
        operands = insn.get("operands", "").strip()
        address = insn.get("address")
        if mnemonic.startswith("call") and operands.startswith("0x"):
            try:
                target = int(operands.split()[0], 16)
                candidates[target] = {
                    "address": hex(target),
                    "method": "Direct call target heuristic",
                }
            except ValueError:
                pass
        if mnemonic == "push" and operands in {"rbp", "ebp"}:
            try:
                current = int(address, 16)
                candidates[current] = {
                    "address": hex(current),
                    "method": "Common frame-pointer prologue heuristic",
                }
            except (TypeError, ValueError):
                pass
    return sorted(candidates.values(), key=lambda x: int(x["address"], 16))
def _yara_match_evidence(match: Any) -> List[Dict[str, Any]]:
    evidence = []
    for item in getattr(match, "strings", []) or []:
        try:
            if hasattr(item, "instances"):
                identifier = getattr(item, "identifier", None)
                for instance in item.instances:
                    evidence.append({"identifier": identifier,
                                     "offset": hex(int(instance.offset))})
            elif isinstance(item, tuple) and len(item) >= 2:
                offset, identifier = item[0], item[1]
                evidence.append({"identifier": str(identifier), "offset": hex(int(offset))})
        except Exception:
            continue
    unique = {(x.get("identifier"), x.get("offset")): x for x in evidence}
    return sorted(unique.values(), key=lambda x: (int(x["offset"], 16), str(x["identifier"])))
def _yara_match_record(match: Any) -> Dict[str, Any]:
    return {"rule": match.rule, "namespace": match.namespace,
            "tags": list(match.tags), "meta": dict(match.meta),
            "strings": _yara_match_evidence(match)}
def analyze_yara(data: bytes, rules_path: Optional[Path]) -> Dict[str, Any]:
    result: Dict[str, Any] = {
        "available": YARA_AVAILABLE, "builtin_matches": [],
        "external_rules": None, "warnings": [],
    }
    if not YARA_AVAILABLE:
        result["warnings"].append("yara-python is not installed. Install with: pip install yara-python")
        if rules_path:
            result["external_rules"] = {"status": "not_scanned_dependency_missing", "matches": []}
        return result
    try:
        rules = yara.compile(source=BUILTIN_YARA_RULES)
        result["builtin_matches"] = [_yara_match_record(m) for m in rules.match(data=data)]
    except Exception as exc:
        result["warnings"].append(f"Built-in YARA scan failed: {type(exc).__name__}: {exc}")

    if rules_path:
        if not rules_path.is_file():
            result["external_rules"] = {"status": "missing", "path": str(rules_path), "matches": []}
            result["warnings"].append(f"YARA rules file not found: {rules_path}")
        else:
            try:
                rules_bytes = rules_path.read_bytes()
                source_text = rules_bytes.decode("utf-8-sig", errors="replace")
                rule_count = len(re.findall(r"(?m)^\s*rule\s+[A-Za-z_][A-Za-z0-9_]*", source_text))
                external = yara.compile(filepath=str(rules_path))
                matches = external.match(data=data)
                result["external_rules"] = {
                    "status": "scanned", "path": str(rules_path),
                    "sha256": hashlib.sha256(rules_bytes).hexdigest(),
                    "rule_count": rule_count,
                    "matches": [_yara_match_record(m) for m in matches],
                }
            except Exception as exc:
                result["external_rules"] = {"status": "error", "matches": []}
                result["warnings"].append(f"External YARA compile/scan failed: {type(exc).__name__}: {exc}")
    else:
        result["external_rules"] = {"status": "not_supplied", "matches": []}
        result["warnings"].append("No external YARA rules file supplied. Built-in rules were still scanned.")
    result["interpretation"] = (
        "YARA matches are indicators, not a definitive malware verdict. Each match includes "
        "matched string identifiers and file offsets where the installed yara-python API exposes them."
    )
    return result
def analyze_authenticode(path: Path) -> Dict[str, Any]:
    if os.name != "nt":
        return {
            "available": False, "status": "unsupported_platform",
            "message": "Authenticode verification through PowerShell is Windows-only.",
        }
    ps_script = r'''
$ErrorActionPreference = 'Stop'
$s = Get-AuthenticodeSignature -LiteralPath $env:PE_ANALYZER_TARGET
$out = [ordered]@{
  Status = [string]$s.Status
  StatusMessage = [string]$s.StatusMessage
  SignatureType = [string]$s.SignatureType
  IsOSBinary = [bool]$s.IsOSBinary
  Path = [string]$s.Path
  SignerSubject = $null
  SignerIssuer = $null
  SignerThumbprint = $null
  SignerNotBefore = $null
  SignerNotAfter = $null
  SignerSerialNumber = $null
  TimestampSubject = $null
}
if ($null -ne $s.SignerCertificate) {
  $c = $s.SignerCertificate
  $out.SignerSubject = [string]$c.Subject
  $out.SignerIssuer = [string]$c.Issuer
  $out.SignerThumbprint = [string]$c.Thumbprint
  $out.SignerNotBefore = $c.NotBefore.ToUniversalTime().ToString('o')
  $out.SignerNotAfter = $c.NotAfter.ToUniversalTime().ToString('o')
  $out.SignerSerialNumber = [string]$c.SerialNumber
}
if ($null -ne $s.TimeStamperCertificate) {
  $out.TimestampSubject = [string]$s.TimeStamperCertificate.Subject
}
$out | ConvertTo-Json -Compress -Depth 4
'''
    env = os.environ.copy()
    env["PE_ANALYZER_TARGET"] = str(path.resolve())
    try:
        completed = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", ps_script],
            capture_output=True, text=True, timeout=30, env=env,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if completed.returncode != 0:
            return {
                "available": True, "status": "error",
                "error": completed.stderr.strip() or completed.stdout.strip(),
            }
        result = json.loads(completed.stdout.strip())
        result["available"] = True
        raw_message = str(result.get("StatusMessage") or "").strip()
        status = str(result.get("Status") or "")
        if status.lower() == "notsigned":
            result["StatusMessage"] = "No embedded Authenticode signature was found."
        elif any(token in raw_message.lower() for token in ("execution policy", "running scripts is disabled", "cannot be loaded because")):
            result["StatusMessage"] = "PowerShell policy boilerplate omitted; use the signature Status field."
        else:
            cleaned = re.sub(r"\s+", " ", raw_message).strip()
            cleaned = re.sub(r"(?i)you cannot run this script.*$", "", cleaned).strip()
            result["StatusMessage"] = cleaned[:500] if cleaned else None
        result["verification_note"] = (
            "Valid means Windows reports a valid Authenticode signature at scan time. "
            "NotSigned means no embedded Authenticode signature was found. Signature "
            "validity is not a malware verdict."
        )
        return result
    except FileNotFoundError:
        return {"available": False, "status": "powershell_not_found"}
    except subprocess.TimeoutExpired:
        return {"available": True, "status": "timeout"}
    except Exception as exc:
        return {"available": True, "status": "error", "error": str(exc)}
def analyze_rich_header(pe: pefile.PE) -> Dict[str, Any]:
    raw = getattr(pe, "__data__", b"") or b""
    try:
        e_lfanew = struct.unpack_from("<I", raw, 0x3C)[0]
        search_end = min(max(e_lfanew, 0x40), len(raw))
        rich_pos = raw.rfind(b"Rich", 0x40, search_end)
        if rich_pos < 0 or rich_pos + 8 > len(raw):
            return {"present": False, "entries": [], "decode_status": "not_found"}
        key_bytes = raw[rich_pos + 4:rich_pos + 8]
        key = struct.unpack("<I", key_bytes)[0]
        dans_encoded = struct.unpack("<I", struct.pack("<I", 0x536E6144))[0] ^ key
        dans_pos = None
        for pos in range(rich_pos - 4, 0x3F, -4):
            if pos + 4 <= rich_pos:
                value = struct.unpack_from("<I", raw, pos)[0]
                if value == dans_encoded:
                    dans_pos = pos
                    break
        if dans_pos is None:
            return {"present": True, "xor_key": hex(key), "entries": [],
                    "decode_status": "dans_marker_not_found"}
        entries = []
        cursor = dans_pos + 16 
        if (rich_pos - cursor) % 8 != 0:
            return {"present": True, "xor_key": hex(key), "entries": [],
                    "decode_status": "invalid_entry_alignment"}
        while cursor + 8 <= rich_pos:
            compid_enc, count_enc = struct.unpack_from("<II", raw, cursor)
            compid = compid_enc ^ key
            count = count_enc ^ key
            if compid or count:
                entries.append({"compid": hex(compid), "prodid": (compid >> 16) & 0xFFFF,
                                "build": compid & 0xFFFF, "count": count})
            cursor += 8
        return {"present": True, "xor_key": hex(key), "rich_offset": hex(rich_pos),
                "dans_offset": hex(dans_pos), "entries": entries,
                "entry_count": len(entries), "decode_status": "decoded" if entries else "decoded_no_entries",
                "note": "Rich header product/build IDs are compiler/build-tool fingerprints, not proof of authorship."}
    except (struct.error, ValueError, TypeError, OverflowError) as exc:
        return {"present": True, "entries": [], "decode_status": "decode_error",
                "error": f"Rich header could not be decoded ({type(exc).__name__})."}
    except Exception as exc:
        return {"present": True, "entries": [], "decode_status": "decode_error",
                "error": f"Unexpected Rich header parsing failure ({type(exc).__name__})."}
def _version_text(value: Any) -> Optional[str]:
    if isinstance(value, bytes):
        raw = value
        if b"\x00" in raw:
            try:
                text = raw.decode("utf-16le").rstrip("\x00").strip()
                if text:
                    return text
            except UnicodeDecodeError:
                pass
        text = raw.decode("utf-8", errors="replace").rstrip("\x00").strip()
        return text or None
    if isinstance(value, str):
        return value.strip() or None
    if isinstance(value, (int, float)):
        return str(value)
    return None
def _walk_version_nodes(node: Any, output: Dict[str, str], depth: int = 0) -> None:
    if node is None or depth > 12:
        return
    key = getattr(node, "key", None)
    if key is None:
        key = getattr(node, "Key", None)
    if key is None:
        key = getattr(node, "name", None)
    value = getattr(node, "value", None)
    if value is None:
        value = getattr(node, "Value", None)
    if key is not None and value is not None:
        ktext = _version_text(key)
        vtext = _version_text(value)
        if ktext and vtext and ktext.lower() not in {"stringfileinfo", "varfileinfo", "translation"}:
            output[ktext] = vtext
        return
    if isinstance(node, dict):
        for child_key, child_value in node.items():
            ktext = _version_text(child_key)
            vtext = _version_text(child_value)
            if ktext and vtext and ktext.lower() not in {"stringfileinfo", "varfileinfo", "translation"}:
                output[ktext] = vtext
        return
    if isinstance(node, (list, tuple)):
        for child in node:
            _walk_version_nodes(child, output, depth + 1)
        return
    for attr in ("StringTable", "entries", "children", "StringFileInfo", "VarFileInfo"):
        child = getattr(node, attr, None)
        if child is not None and child is not node:
            _walk_version_nodes(child, output, depth + 1)
def analyze_version_info(pe: pefile.PE) -> Dict[str, Any]:
    strings: Dict[str, str] = {}
    fixed = []
    try:
        _walk_version_nodes(getattr(pe, "FileInfo", None), strings)
        for info in getattr(pe, "VS_FIXEDFILEINFO", []) or []:
            fixed.append({
                "file_version_ms": getattr(info, "FileVersionMS", None),
                "file_version_ls": getattr(info, "FileVersionLS", None),
                "product_version_ms": getattr(info, "ProductVersionMS", None),
                "product_version_ls": getattr(info, "ProductVersionLS", None),
                "file_flags": hex(getattr(info, "FileFlags", 0)),
                "file_os": hex(getattr(info, "FileOS", 0)),
                "file_type": hex(getattr(info, "FileType", 0)),
            })
        deduped = []
        for entry in fixed:
            if entry not in deduped:
                deduped.append(entry)
        fixed = deduped
    except Exception as exc:
        return {"available": False, "strings": strings, "fixed_file_info": fixed,
                "note": f"Version resource parsing issue ({type(exc).__name__})."}
    return {"available": bool(strings or fixed), "strings": strings,
            "fixed_file_info": fixed,
            "note": "Version resource fields are metadata supplied by the file and may be absent or forged."}
def detect_framework_fingerprints(strings: List[Dict[str, str]]) -> Dict[str, Any]:
    corpus = "\n".join(item.get("value", "") for item in strings).lower()
    indicators = []
    possible = []
    if re.search(r"\.cargo[\\/]registry", corpus) or re.search(r"\.rustup[\\/]", corpus):
        indicators.append({"framework": "Rust", "evidence": "Cargo/Rustup filesystem path", "confidence": "high"})
    if "app.asar" in corpus or "electron.exe" in corpus or "chrome-sandbox" in corpus:
        evidence = [x for x in ("app.asar", "electron.exe", "chrome-sandbox") if x in corpus]
        indicators.append({"framework": "Electron", "evidence": evidence, "confidence": "high"})
    elif "electron" in corpus:
        possible.append({"framework": "Electron", "evidence": ["electron substring only"], "confidence": "low", "status": "possible_only_not_confirmed"})
    tauri_strong = []
    for pattern in (r"tauri-\d+\.\d+\.\d+", r"wry-\d+\.\d+\.\d+", r"tauri-plugin-[a-z0-9_-]+",
                    r"tauri\.conf\.json", r"tauri::[a-z_]+"):
        found = re.search(pattern, corpus)
        if found:
            tauri_strong.append(found.group(0))
    if tauri_strong:
        indicators.append({"framework": "Tauri", "evidence": sorted(set(tauri_strong))[:4],
                           "confidence": "high"})
    elif "tauri" in corpus or "wry" in corpus:
        possible.append({"framework": "Tauri", "evidence": [x for x in ("tauri", "wry") if x in corpus],
                         "confidence": "low", "status": "possible_only_not_confirmed"})
    return {"detected": bool(indicators), "indicators": indicators,
            "possible_indicators": possible,
            "note": "Framework detections require stronger package/runtime markers; bare substrings are reported only as low-confidence possibilities."}
def analyze_headers(pe: pefile.PE) -> Dict[str, Any]:
    timestamp = pe.FILE_HEADER.TimeDateStamp
    try:
        timestamp_text = datetime.fromtimestamp(timestamp, tz=timezone.utc).isoformat()
    except (OverflowError, OSError, ValueError):
        timestamp_text = f"invalid_timestamp:{timestamp}"
    machine = pe.FILE_HEADER.Machine
    architecture = "x64" if machine == 0x8664 else "x86" if machine == 0x14c else hex(machine)
    return {
        "architecture": architecture, "machine": hex(machine),
        "timestamp_unix": timestamp, "timestamp_utc": timestamp_text,
        "entry_point_rva": hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint),
        "image_base": hex(pe.OPTIONAL_HEADER.ImageBase),
        "image_size": pe.OPTIONAL_HEADER.SizeOfImage,
        "subsystem": pe.OPTIONAL_HEADER.Subsystem,
        "sections_count": pe.FILE_HEADER.NumberOfSections,
        "optional_header_magic": hex(pe.OPTIONAL_HEADER.Magic),
        "checksum": hex(pe.OPTIONAL_HEADER.CheckSum),
        "characteristics": hex(pe.FILE_HEADER.Characteristics),
    }
def analyze_tls(pe: pefile.PE) -> List[str]:
    callbacks = []
    directory = getattr(pe, "DIRECTORY_ENTRY_TLS", None)
    if not directory:
        return callbacks
    try:
        callback_va = directory.struct.AddressOfCallBacks
        if callback_va:
            rva = callback_va - pe.OPTIONAL_HEADER.ImageBase
            offset = pe.get_offset_from_rva(rva)
            ptr_size = 8 if pe.FILE_HEADER.Machine == 0x8664 else 4
            raw = pe.__data__
            for _ in range(64): 
                if offset + ptr_size > len(raw):
                    break
                value = int.from_bytes(raw[offset:offset + ptr_size], "little")
                offset += ptr_size
                if value == 0:
                    break
                callbacks.append(hex(value))
    except Exception:
        pass
    return callbacks
def analyze_file(path: Path, output_path: Optional[Path], yara_path: Optional[Path],
                 extract_overlay: bool, overlay_dir: Optional[Path],
                 disasm_limit: int, no_disassembly: bool,
                 extract_embedded_pes: bool = False) -> Dict[str, Any]:
    data = path.read_bytes()
    pe = pefile.PE(data=data, fast_load=False)
    target_dir = None
    if extract_overlay:
        target_dir = overlay_dir or (output_path.parent if output_path else path.parent)
    strings = extract_strings(data)
    report = {
        "tool": "PE By : z01309z", "version": VERSION,
        "analysis_time_utc": datetime.now(timezone.utc).isoformat(),
        "file": str(path.resolve()), "file_size": len(data),
        "hashes": hash_file(path),
        "headers": analyze_headers(pe),
        "sections": analyze_sections(pe),
        "imports": analyze_imports(pe),
        "exports": analyze_exports(pe),
        "rich_header": analyze_rich_header(pe),
        "version_info": analyze_version_info(pe),
        "packer_detection": detect_packers(pe),
        "security": security_flags(pe),
        "resources": analyze_resources(pe),
        "tls_callbacks": analyze_tls(pe),
        "overlay": inspect_overlay(path, pe, target_dir, data),
        "strings": strings,
        "framework_fingerprints": detect_framework_fingerprints(strings),
        "embedded_pe_carving": carve_embedded_pes_from_sections(pe, data),
        "authenticode": analyze_authenticode(path),
        "yara": analyze_yara(data, yara_path),
        "disassembly": (
            {"available": False, "disabled_by_user": True, "instructions": []}
            if no_disassembly else disassemble_executable_sections(pe, disasm_limit)
        ),
        "warnings": [],
    }
    if extract_embedded_pes and report["embedded_pe_carving"]:
        embedded_dir = target_dir or (output_path.parent if output_path else path.parent)
        report["embedded_pe_extraction"] = extract_carved_embedded_pes(
            path, report["embedded_pe_carving"], embedded_dir, data=data
        )
    else:
        report["embedded_pe_extraction"] = {"enabled": False, "note": "Detection only; use --extract-embedded-pes to explicitly extract validated candidates."}
    yara_section = report.get("yara") or {}
    packer_findings = report.get("packer_detection") or []
    structural_name = (packer_findings[0].get("name")
                       if packer_findings and isinstance(packer_findings[0], dict) else None)
    external_rules = yara_section.get("external_rules") if isinstance(yara_section, dict) else None
    if isinstance(external_rules, dict):
        for match_record in external_rules.get("matches") or []:
            haystack = (f'{match_record.get("rule", "")} '
                        f'{json.dumps(match_record.get("meta", {}), ensure_ascii=False)}').lower()
            if any(token in haystack for token in ("packer", "packing", "obfuscat", "protector")):
                match_record["context_warning"] = (
                    "String-only match. Packer substrings are frequently incidental in large binaries "
                    "(for example 'MPRESS' inside 'COMPRESSION_ERROR' or 'UPX' inside compressed data). "
                    f"Structural packer_detection reports: {structural_name}. Do not conclude packing "
                    "from string matches alone."
                )
    report["function_candidates"] = find_function_candidates(
        report["disassembly"], pe.OPTIONAL_HEADER.ImageBase
    )
    report["control_flow_summary"] = {
        "call_count": report["disassembly"].get("call_count", 0),
        "branch_count": report["disassembly"].get("branch_count", 0),
        "note": "Instruction counts are static disassembly observations, not a runtime execution trace."
    }
    if not CAPSTONE_AVAILABLE and not no_disassembly:
        report["warnings"].append(
            "Capstone unavailable; install with: pip install capstone"
        )
    if not YARA_AVAILABLE:
        report["warnings"].append(
            "YARA unavailable; install yara-python to enable YARA scanning."
        )
    if report["embedded_pe_carving"]:
        report["warnings"].append(
            f"Found {len(report['embedded_pe_carving'])} validated embedded PE candidate(s) inside section data. "
            "Detection only: candidates are identified but not written to disk unless --extract-embedded-pes is supplied."
        )
    if report["overlay"].get("present") and report["overlay"].get("entropy", 0) >= 7.0:
        report["warnings"].append(
            "Overlay entropy is high. This is not proof of encryption or malicious content."
        )
    return report
def main() -> int:
    parser = argparse.ArgumentParser(
        description="PE By : z01309z"
    )
    parser.add_argument("file", help="Path to the Windows PE file")
    parser.add_argument("-o", "--output", help="Write complete JSON report to this path")
    parser.add_argument("--yara", help="Path to an additional YARA rules file")
    parser.add_argument(
        "--extract-overlay", action="store_true",
        help="Extract overlay as <target>.overlay.bin without executing it"
    )
    parser.add_argument(
        "--overlay-dir",
        help="Directory for extracted overlay (default: report directory or target directory)"
    )
    parser.add_argument(
        "--disasm-limit", type=int, default=0,
        help="Optional maximum total instructions. Default 0 means unlimited."
    )
    parser.add_argument(
        "--no-disassembly", action="store_true",
        help="Skip disassembly (useful for very large executables)"
    )
    parser.add_argument(
        "--extract-embedded-pes", action="store_true",
        help="Extract validated embedded PE candidates found inside sections"
    )
    args = parser.parse_args()
    target = Path(args.file).expanduser()
    if not target.is_file():
        print(f"[ERROR] File not found: {target}", file=sys.stderr)
        return 2
    if args.disasm_limit < 0:
        print("[ERROR] --disasm-limit must be zero or greater.", file=sys.stderr)
        return 2
    yara_path = Path(args.yara).expanduser() if args.yara else None
    overlay_dir = Path(args.overlay_dir).expanduser() if args.overlay_dir else None
    output_path = Path(args.output).expanduser() if args.output else None
    try:
        report = analyze_file(
            target, output_path, yara_path, args.extract_overlay,
            overlay_dir, args.disasm_limit, args.no_disassembly,
            args.extract_embedded_pes
        )
    except pefile.PEFormatError as exc:
        print(f"Invalid or unsupported PE file: {exc}", file=sys.stderr)
        return 3
    except PermissionError as exc:
        print(f"Permission denied: {exc}", file=sys.stderr)
        return 4
    except Exception as exc:
        print(f"Analysis failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 5

    rendered = json.dumps(report, indent=2, ensure_ascii=False)
    if output_path:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(rendered, encoding="utf-8")
        print(f"Full report saved: {output_path.resolve()}")
    else:
        print(rendered)
    disasm = report["disassembly"]
    print("\nAnalysis complete")
    print(f"File: {target.name}")
    print(f"SHA256: {report['hashes']['sha256']}")
    print(f"Imports: {report['imports']['total']}")
    print(f"Strings: {len(report['strings'])}")
    print(f"Overlay: {report['overlay'].get('size', 0)} bytes")
    print(f"Disassembly instructions: {disasm.get('instruction_count', 0)}")
    print(f"Disassembly truncated: {disasm.get('truncated', False)}")
    if report["warnings"]:
        print("\nWarnings:")
        for warning in report["warnings"]:
            print(f"    - {warning}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
