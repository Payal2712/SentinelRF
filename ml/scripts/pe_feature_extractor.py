"""Static PE (Windows Executable) feature extractor with EMBER 2018 schema parity.

IMPORTANT:
- Opens and inspects PE bytes strictly in read-only memory/binary mode.
- NEVER executes any PE binary.
- Computes the exact same feature set from EMBER 2018 JSONL records (training/eval)
  and from live PE bytes via `pefile` (inference).
"""

from __future__ import annotations

import math
import re
from collections import Counter
from typing import Any, Dict, List, Tuple

import pefile

PE_FEATURE_COLUMNS: List[str] = [
    # Byte distribution & entropy
    "file_size_bytes",
    "overall_entropy",
    "printable_ascii_ratio",
    "null_byte_ratio",
    "high_byte_ratio",
    "high_entropy_window_ratio",
    "low_entropy_window_ratio",
    # String statistics
    "num_strings",
    "avg_string_length",
    "string_entropy",
    "mz_string_count",
    "path_string_count",
    "url_string_count",
    "registry_string_count",
    # PE general & header flags
    "vsize",
    "vsize_to_size_ratio",
    "has_debug",
    "num_exports",
    "num_imports",
    "num_imported_dlls",
    "has_relocations",
    "has_resources",
    "has_signature",
    "has_tls",
    "coff_timestamp",
    "is_64bit",
    "is_dll",
    "sizeof_code",
    "sizeof_headers",
    "major_linker_version",
    "num_coff_characteristics",
    "num_dll_characteristics",
    # Section metrics & per-section entropy
    "num_sections",
    "max_section_entropy",
    "min_section_entropy",
    "mean_section_entropy",
    "num_executable_sections",
    "num_writable_executable_sections",
    "num_zero_raw_size_sections",
    "max_section_vsize_ratio",
    "has_standard_text_section",
    "nonstandard_section_count",
    # Security-relevant API import indicators
    "suspicious_api_count",
    "has_dynamic_loading_apis",
]

STANDARD_SECTION_NAMES: set[str] = {
    ".text",
    ".rdata",
    ".data",
    ".rsrc",
    ".reloc",
    ".idata",
    ".edata",
    ".pdata",
    ".bss",
    ".tls",
    ".xdata",
}

SUSPICIOUS_API_PREFIXES: tuple[str, ...] = (
    "virtualalloc",
    "virtualprotect",
    "writeprocessmemory",
    "createremotethread",
    "ntunmapviewofsection",
    "isdebuggerpresent",
    "checkremotedebuggerpresent",
    "urldownloadtofile",
    "internetopen",
    "shellexecute",
    "winexec",
    "cryptencrypt",
    "regsetvalue",
    "setwindowshook",
    "openprocess",
    "readprocessmemory",
)

DYNAMIC_LOADING_APIS: tuple[str, ...] = ("loadlibrary", "getprocaddress")

_ASCII_STRING_RE = re.compile(rb"[\x20-\x7f]{5,}")
_PATH_RE = re.compile(rb"c:\\", re.IGNORECASE)
_URL_RE = re.compile(rb"https?://", re.IGNORECASE)
_REGISTRY_RE = re.compile(rb"HKEY_")


def _shannon_entropy_from_counts(counts: Counter[int] | List[int], total: int) -> float:
    if total <= 0:
        return 0.0
    entropy = 0.0
    iterator = counts.values() if isinstance(counts, Counter) else counts
    for count in iterator:
        if count > 0:
            p = count / total
            entropy -= p * math.log2(p)
    return float(entropy)


def _shannon_entropy_from_bytes(data: bytes) -> float:
    if not data:
        return 0.0
    return _shannon_entropy_from_counts(Counter(data), len(data))


def _window_entropy_ratios_from_bytes(data: bytes, window: int = 2048, step: int = 1024) -> Tuple[float, float]:
    """Approximate EMBER's 2KB sliding-window high/low entropy ratios."""
    if not data:
        return 0.0, 0.0
    if len(data) <= window:
        ent = _shannon_entropy_from_bytes(data)
        return (1.0 if ent >= 7.0 else 0.0), (1.0 if ent < 2.0 else 0.0)

    total_windows = 0
    high_windows = 0
    low_windows = 0
    for start in range(0, len(data) - window + 1, step):
        ent = _shannon_entropy_from_bytes(data[start : start + window])
        total_windows += 1
        if ent >= 7.0:
            high_windows += 1
        elif ent < 2.0:
            low_windows += 1

    if total_windows == 0:
        return 0.0, 0.0
    return high_windows / total_windows, low_windows / total_windows


def _count_suspicious_apis(imports_dict: Dict[str, List[str]]) -> Tuple[int, int]:
    suspicious_hits = 0
    has_dynamic = 0
    for api_list in imports_dict.values():
        for api_name in api_list:
            lower = api_name.lower()
            if any(lower.startswith(prefix) for prefix in SUSPICIOUS_API_PREFIXES):
                suspicious_hits += 1
            if any(lower.startswith(prefix) for prefix in DYNAMIC_LOADING_APIS):
                has_dynamic = 1
    return suspicious_hits, has_dynamic


def extract_pe_features_from_ember_record(record: Dict[str, Any]) -> Dict[str, float]:
    """Extract PE_FEATURE_COLUMNS deterministically from an EMBER 2018 JSONL record."""
    histogram = record.get("histogram") or [0] * 256
    hist_sum = float(sum(histogram)) or 1.0
    hist_norm = [float(x) / hist_sum for x in histogram]

    overall_entropy = 0.0
    for p in hist_norm:
        if p > 0.0:
            overall_entropy -= p * math.log2(p)

    printable_ascii_ratio = sum(hist_norm[32:127])
    null_byte_ratio = hist_norm[0]
    high_byte_ratio = sum(hist_norm[128:256])

    byteentropy = record.get("byteentropy") or [0] * 256
    be_sum = float(sum(byteentropy)) or 1.0
    # 16 entropy bins x 16 byte bins -> sum each 16-element row
    row_sums = [sum(byteentropy[i * 16 : (i + 1) * 16]) / be_sum for i in range(16)]
    high_entropy_window_ratio = sum(row_sums[14:16])
    low_entropy_window_ratio = sum(row_sums[0:4])

    strings = record.get("strings") or {}
    general = record.get("general") or {}
    header = record.get("header") or {}
    coff = header.get("coff") or {}
    optional = header.get("optional") or {}
    sections = (record.get("section") or {}).get("sections") or []
    imports = record.get("imports") or {}

    file_size = max(int(general.get("size", 0)), 0)
    vsize = max(int(general.get("vsize", 0)), 0)

    entropies = [float(sec.get("entropy", 0.0)) for sec in sections]
    exec_sections = 0
    rwx_sections = 0
    zero_raw_sections = 0
    max_sec_vsize_ratio = 0.0
    has_text = 0
    nonstandard_count = 0

    for sec in sections:
        props = set(sec.get("props") or [])
        sec_name = str(sec.get("name", "")).strip("\x00 ").lower()
        sec_size = int(sec.get("size", 0))
        sec_vsize = int(sec.get("vsize", 0))

        is_exec = "MEM_EXECUTE" in props
        is_write = "MEM_WRITE" in props
        if is_exec:
            exec_sections += 1
        if is_exec and is_write:
            rwx_sections += 1
        if sec_size == 0:
            zero_raw_sections += 1
        max_sec_vsize_ratio = max(max_sec_vsize_ratio, sec_vsize / max(sec_size, 1))
        if sec_name == ".text":
            has_text = 1
        elif sec_name not in STANDARD_SECTION_NAMES:
            nonstandard_count += 1

    suspicious_apis, has_dynamic = _count_suspicious_apis(imports)
    coff_chars = coff.get("characteristics") or []
    dll_chars = optional.get("dll_characteristics") or []

    return {
        "file_size_bytes": float(file_size),
        "overall_entropy": round(overall_entropy, 6),
        "printable_ascii_ratio": round(printable_ascii_ratio, 6),
        "null_byte_ratio": round(null_byte_ratio, 6),
        "high_byte_ratio": round(high_byte_ratio, 6),
        "high_entropy_window_ratio": round(high_entropy_window_ratio, 6),
        "low_entropy_window_ratio": round(low_entropy_window_ratio, 6),
        "num_strings": float(strings.get("numstrings", 0)),
        "avg_string_length": float(strings.get("avlength", 0.0)),
        "string_entropy": float(strings.get("entropy", 0.0)),
        "mz_string_count": float(strings.get("MZ", 0)),
        "path_string_count": float(strings.get("paths", 0)),
        "url_string_count": float(strings.get("urls", 0)),
        "registry_string_count": float(strings.get("registry", 0)),
        "vsize": float(vsize),
        "vsize_to_size_ratio": round(vsize / max(file_size, 1), 6),
        "has_debug": float(general.get("has_debug", 0)),
        "num_exports": float(general.get("exports", 0)),
        "num_imports": float(general.get("imports", 0)),
        "num_imported_dlls": float(len(imports)),
        "has_relocations": float(general.get("has_relocations", 0)),
        "has_resources": float(general.get("has_resources", 0)),
        "has_signature": float(general.get("has_signature", 0)),
        "has_tls": float(general.get("has_tls", 0)),
        "coff_timestamp": float(coff.get("timestamp", 0)),
        "is_64bit": 1.0 if optional.get("magic") == "PE32+" else 0.0,
        "is_dll": 1.0 if "DLL" in coff_chars else 0.0,
        "sizeof_code": float(optional.get("sizeof_code", 0)),
        "sizeof_headers": float(optional.get("sizeof_headers", 0)),
        "major_linker_version": float(optional.get("major_linker_version", 0)),
        "num_coff_characteristics": float(len(coff_chars)),
        "num_dll_characteristics": float(len(dll_chars)),
        "num_sections": float(len(sections)),
        "max_section_entropy": round(max(entropies), 6) if entropies else 0.0,
        "min_section_entropy": round(min(entropies), 6) if entropies else 0.0,
        "mean_section_entropy": round(sum(entropies) / len(entropies), 6) if entropies else 0.0,
        "num_executable_sections": float(exec_sections),
        "num_writable_executable_sections": float(rwx_sections),
        "num_zero_raw_size_sections": float(zero_raw_sections),
        "max_section_vsize_ratio": round(min(max_sec_vsize_ratio, 1000.0), 6),
        "has_standard_text_section": float(has_text),
        "nonstandard_section_count": float(nonstandard_count),
        "suspicious_api_count": float(suspicious_apis),
        "has_dynamic_loading_apis": float(has_dynamic),
    }


def extract_pe_features_from_bytes(data: bytes) -> Tuple[Dict[str, float], Dict[str, Any]]:
    """Parse raw PE bytes safely via pefile and return (PE_FEATURE_COLUMNS dict, structural_report)."""
    total_len = len(data)
    counts = Counter(data)
    overall_entropy = _shannon_entropy_from_counts(counts, total_len)
    printable_count = sum(counts[b] for b in range(32, 127))
    high_byte_count = sum(counts[b] for b in range(128, 256))
    high_win_ratio, low_win_ratio = _window_entropy_ratios_from_bytes(data)

    # String statistics matching EMBER's 5+ printable ASCII extraction
    matches = _ASCII_STRING_RE.findall(data)
    num_strings = len(matches)
    total_str_chars = sum(len(m) for m in matches)
    avg_str_len = (total_str_chars / num_strings) if num_strings else 0.0
    if total_str_chars:
        char_counts = Counter(b for m in matches for b in m)
        string_entropy = _shannon_entropy_from_counts(char_counts, total_str_chars)
    else:
        string_entropy = 0.0

    mz_count = data.count(b"MZ")
    path_count = len(_PATH_RE.findall(data))
    url_count = len(_URL_RE.findall(data))
    reg_count = len(_REGISTRY_RE.findall(data))

    structural_report: Dict[str, Any] = {
        "valid_pe": False,
        "machine": None,
        "is_64bit": False,
        "is_dll": False,
        "has_signature": False,
        "sections": [],
        "imported_dlls": [],
        "suspicious_apis": [],
        "export_count": 0,
        "warnings": [],
    }

    pe = None
    try:
        pe = pefile.PE(data=data, fast_load=False)
        structural_report["valid_pe"] = True

        opt = pe.OPTIONAL_HEADER
        file_hdr = pe.FILE_HEADER
        vsize = int(getattr(opt, "SizeOfImage", 0))
        is_64bit = getattr(opt, "Magic", 0) == 0x20B
        is_dll = bool(file_hdr.Characteristics & 0x2000)

        def _has_dir(index: int) -> int:
            try:
                entry = opt.DATA_DIRECTORY[index]
                return 1 if entry.VirtualAddress != 0 else 0
            except (IndexError, AttributeError):
                return 0

        has_debug = _has_dir(pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DEBUG"])
        has_reloc = _has_dir(pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_BASERELOC"])
        has_res = _has_dir(pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"])
        has_sig = _has_dir(pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"])
        has_tls = _has_dir(pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_TLS"])

        imports_dict: Dict[str, List[str]] = {}
        total_imports = 0
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            for dll_entry in pe.DIRECTORY_ENTRY_IMPORT:
                dll_name = dll_entry.dll.decode("utf-8", errors="replace") if dll_entry.dll else "unknown"
                api_names: List[str] = []
                for imp in dll_entry.imports:
                    if imp.name:
                        api_names.append(imp.name.decode("utf-8", errors="replace"))
                    else:
                        api_names.append(f"ord_{imp.ordinal}")
                imports_dict[dll_name] = api_names
                total_imports += len(api_names)

        num_exports = 0
        if hasattr(pe, "DIRECTORY_ENTRY_EXPORT") and pe.DIRECTORY_ENTRY_EXPORT.symbols:
            num_exports = len(pe.DIRECTORY_ENTRY_EXPORT.symbols)

        entropies: List[float] = []
        exec_sections = 0
        rwx_sections = 0
        zero_raw_sections = 0
        max_sec_vsize_ratio = 0.0
        has_text = 0
        nonstandard_count = 0

        for sec in pe.sections:
            sec_name = sec.Name.decode("utf-8", errors="replace").strip("\x00 ")
            sec_entropy = float(sec.get_entropy())
            entropies.append(sec_entropy)
            sec_raw = int(sec.SizeOfRawData)
            sec_virt = int(sec.Misc_VirtualSize)
            chars = int(sec.Characteristics)
            is_exec = bool(chars & 0x20000000)
            is_write = bool(chars & 0x80000000)
            if is_exec:
                exec_sections += 1
            if is_exec and is_write:
                rwx_sections += 1
                structural_report["warnings"].append(
                    f"Section '{sec_name}' is both writable and executable (RWX)."
                )
            if sec_raw == 0:
                zero_raw_sections += 1
            if sec_entropy >= 7.2:
                structural_report["warnings"].append(
                    f"Section '{sec_name}' has high entropy ({sec_entropy:.2f}), suggesting packing or compression."
                )
            max_sec_vsize_ratio = max(max_sec_vsize_ratio, sec_virt / max(sec_raw, 1))
            if sec_name.lower() == ".text":
                has_text = 1
            elif sec_name.lower() not in STANDARD_SECTION_NAMES:
                nonstandard_count += 1

            structural_report["sections"].append(
                {
                    "name": sec_name,
                    "raw_size": sec_raw,
                    "virtual_size": sec_virt,
                    "entropy": round(sec_entropy, 3),
                    "executable": is_exec,
                    "writable": is_write,
                }
            )

        suspicious_api_count, has_dynamic = _count_suspicious_apis(imports_dict)
        matched_sus_apis = [
            api
            for apis in imports_dict.values()
            for api in apis
            if any(api.lower().startswith(p) for p in SUSPICIOUS_API_PREFIXES)
        ]

        # Count set bits in Characteristics and DllCharacteristics to match EMBER count
        coff_char_count = bin(int(file_hdr.Characteristics)).count("1")
        dll_char_count = bin(int(getattr(opt, "DllCharacteristics", 0))).count("1")

        structural_report.update(
            {
                "machine": hex(file_hdr.Machine),
                "is_64bit": is_64bit,
                "is_dll": is_dll,
                "has_signature": bool(has_sig),
                "imported_dlls": list(imports_dict.keys())[:25],
                "suspicious_apis": matched_sus_apis[:25],
                "export_count": num_exports,
            }
        )

        features: Dict[str, float] = {
            "file_size_bytes": float(total_len),
            "overall_entropy": round(overall_entropy, 6),
            "printable_ascii_ratio": round(printable_count / max(total_len, 1), 6),
            "null_byte_ratio": round(counts[0] / max(total_len, 1), 6),
            "high_byte_ratio": round(high_byte_count / max(total_len, 1), 6),
            "high_entropy_window_ratio": round(high_win_ratio, 6),
            "low_entropy_window_ratio": round(low_win_ratio, 6),
            "num_strings": float(num_strings),
            "avg_string_length": round(avg_str_len, 6),
            "string_entropy": round(string_entropy, 6),
            "mz_string_count": float(mz_count),
            "path_string_count": float(path_count),
            "url_string_count": float(url_count),
            "registry_string_count": float(reg_count),
            "vsize": float(vsize),
            "vsize_to_size_ratio": round(vsize / max(total_len, 1), 6),
            "has_debug": float(has_debug),
            "num_exports": float(num_exports),
            "num_imports": float(total_imports),
            "num_imported_dlls": float(len(imports_dict)),
            "has_relocations": float(has_reloc),
            "has_resources": float(has_res),
            "has_signature": float(has_sig),
            "has_tls": float(has_tls),
            "coff_timestamp": float(getattr(file_hdr, "TimeDateStamp", 0)),
            "is_64bit": 1.0 if is_64bit else 0.0,
            "is_dll": 1.0 if is_dll else 0.0,
            "sizeof_code": float(getattr(opt, "SizeOfCode", 0)),
            "sizeof_headers": float(getattr(opt, "SizeOfHeaders", 0)),
            "major_linker_version": float(getattr(opt, "MajorLinkerVersion", 0)),
            "num_coff_characteristics": float(coff_char_count),
            "num_dll_characteristics": float(dll_char_count),
            "num_sections": float(len(pe.sections)),
            "max_section_entropy": round(max(entropies), 6) if entropies else 0.0,
            "min_section_entropy": round(min(entropies), 6) if entropies else 0.0,
            "mean_section_entropy": round(sum(entropies) / len(entropies), 6) if entropies else 0.0,
            "num_executable_sections": float(exec_sections),
            "num_writable_executable_sections": float(rwx_sections),
            "num_zero_raw_size_sections": float(zero_raw_sections),
            "max_section_vsize_ratio": round(min(max_sec_vsize_ratio, 1000.0), 6),
            "has_standard_text_section": float(has_text),
            "nonstandard_section_count": float(nonstandard_count),
            "suspicious_api_count": float(suspicious_api_count),
            "has_dynamic_loading_apis": float(has_dynamic),
        }
        return features, structural_report
    except pefile.PEFormatError as exc:
        structural_report["warnings"].append(f"Invalid or malformed PE header: {exc}")
        empty_features = {col: 0.0 for col in PE_FEATURE_COLUMNS}
        empty_features.update(
            {
                "file_size_bytes": float(total_len),
                "overall_entropy": round(overall_entropy, 6),
                "printable_ascii_ratio": round(printable_count / max(total_len, 1), 6),
                "null_byte_ratio": round(counts[0] / max(total_len, 1), 6),
                "high_byte_ratio": round(high_byte_count / max(total_len, 1), 6),
                "high_entropy_window_ratio": round(high_win_ratio, 6),
                "low_entropy_window_ratio": round(low_win_ratio, 6),
            }
        )
        return empty_features, structural_report
    finally:
        if pe is not None:
            pe.close()
