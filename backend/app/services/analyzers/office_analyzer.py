"""Static DOC / DOCX / DOCM structural, macro, and relationship analyzer (never executes macros)."""

from __future__ import annotations

import io
import zipfile
import xml.etree.ElementTree as ET
from typing import Any, Dict, List

from oletools.olevba import VBA_Parser

MAX_OOXML_UNCOMPRESSED_BYTES = 50 * 1024 * 1024  # 50 MB decompression safety limit


def analyze_office_document(data: bytes, expected_type: str = "DOCX") -> Dict[str, Any]:
    """Inspect DOC (OLE2) or DOCX/DOCM (OOXML) structure, VBA macros, and external links."""
    findings: List[str] = []
    warnings: List[str] = []
    external_urls: List[str] = []
    embedded_objects: List[str] = []
    has_vba_macros = False
    autoexec_keywords: List[str] = []
    suspicious_vba_keywords: List[str] = []
    valid_structure = False

    if expected_type == "DOCX" or data.startswith((b"PK\x03\x04", b"PK\x05\x06")):
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                infos = zf.infolist()
                total_uncompressed = sum(info.file_size for info in infos)
                if total_uncompressed > MAX_OOXML_UNCOMPRESSED_BYTES:
                    findings.append(
                        f"OOXML archive exceeds safe uncompressed limit ({total_uncompressed} bytes)."
                    )

                names = [info.filename for info in infos]
                has_content_types = "[Content_Types].xml" in names
                has_word_doc = any(name == "word/document.xml" for name in names)
                valid_structure = has_content_types and has_word_doc

                if not valid_structure:
                    findings.append(
                        "Invalid DOCX OOXML structure (missing [Content_Types].xml or word/document.xml)."
                    )

                for name in names:
                    lower = name.lower()
                    if "vbaproject.bin" in lower:
                        has_vba_macros = True
                        findings.append(f"Embedded VBA macro container found: {name}")
                    if lower.startswith("word/embeddings/") or lower.startswith("word/activex/"):
                        embedded_objects.append(name)
                        warnings.append(f"Embedded OLE/ActiveX object found: {name}")

                    # Inspect OOXML .rels files safely for external templates / suspicious links
                    if lower.endswith(".rels") and total_uncompressed <= MAX_OOXML_UNCOMPRESSED_BYTES:
                        try:
                            rel_bytes = zf.read(name)[:512_000]
                            root = ET.fromstring(rel_bytes)
                            for elem in root:
                                target = elem.attrib.get("Target", "")
                                target_mode = elem.attrib.get("TargetMode", "")
                                rel_type = elem.attrib.get("Type", "").lower()
                                if target_mode.lower() == "external" or target.lower().startswith(
                                    ("http://", "https://", "file://", "\\\\")
                                ):
                                    external_urls.append(target[:240])
                                    if "attachedtemplate" in rel_type or "oleobject" in rel_type or target.lower().startswith(("file://", "\\\\")):
                                        findings.append(
                                            f"Suspicious external relationship ({rel_type.split('/')[-1]}): {target[:120]}"
                                        )
                        except Exception:
                            warnings.append(f"Could not parse relationship XML: {name}")
        except zipfile.BadZipFile:
            findings.append("Corrupted or invalid OOXML ZIP container.")
        except Exception as exc:
            warnings.append(f"OOXML inspection warning: {exc}")
    else:
        # Legacy OLE2 .doc check
        valid_structure = data.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1")
        if not valid_structure:
            findings.append("Invalid legacy OLE2 .doc header signature.")

    # Static VBA macro inspection via oletools (read-only; macros are NEVER executed)
    vba_parser = None
    try:
        vba_parser = VBA_Parser(filename="uploaded_doc", data=data)
        if vba_parser.detect_vba_macros():
            has_vba_macros = True
            for kw_type, keyword, description in vba_parser.analyze_macros():
                if kw_type == "AutoExec":
                    autoexec_keywords.append(f"{keyword}: {description}")
                elif kw_type in {"Suspicious", "IOC"}:
                    suspicious_vba_keywords.append(f"{keyword}: {description}")
            if autoexec_keywords:
                findings.append(f"VBA AutoExec macro triggers detected ({len(autoexec_keywords)}).")
            if suspicious_vba_keywords:
                findings.append(
                    f"Suspicious VBA macro API/command keywords detected ({len(suspicious_vba_keywords)})."
                )
    except Exception:
        # Non-OLE/non-macro or malformed files fail cleanly without crashing scan
        pass
    finally:
        if vba_parser is not None:
            vba_parser.close()

    structural_status = "clean"
    if has_vba_macros and (autoexec_keywords or suspicious_vba_keywords):
        structural_status = "high_risk"
    elif has_vba_macros or not valid_structure or any("external relationship" in f.lower() for f in findings):
        structural_status = "suspicious"

    return {
        "analyzer": "office",
        "valid_structure": valid_structure,
        "structural_status": structural_status,
        "macros_detected": has_vba_macros,
        "autoexec_triggers": autoexec_keywords[:10],
        "suspicious_macro_indicators": suspicious_vba_keywords[:15],
        "embedded_objects": embedded_objects[:15],
        "external_urls": external_urls[:20],
        "findings": findings,
        "warnings": warnings,
    }
