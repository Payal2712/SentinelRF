"""Object-aware static PDF structural analyzer (never executes PDF scripts or actions)."""

from __future__ import annotations

import io
import re
from typing import Any, Dict, List, Set

from pypdf import PdfReader
from pypdf.generic import ArrayObject, DictionaryObject, IndirectObject

_OBJ_RE = re.compile(rb"\b\d+\s+\d+\s+obj\b")
_STREAM_RE = re.compile(rb"\bstream\r?\n.*?\bendstream\b", re.S)
_URI_RE = re.compile(rb"https?://[^\s<>()\"'\]]+", re.I)

# Only strip content streams before fallback object-dictionary regex inspection
_STRUCTURAL_JS_ACTION_RE = re.compile(rb"/S\s*/(?:JavaScript|JS)\b")
_STRUCTURAL_LAUNCH_RE = re.compile(rb"/S\s*/Launch\b|/Launch\b")
_STRUCTURAL_OPEN_ACTION_RE = re.compile(rb"/OpenAction\b")
_STRUCTURAL_EMBEDDED_RE = re.compile(rb"/EmbeddedFiles\b")


def _resolve_obj(obj: Any, visited: Set[int] | None = None) -> Any:
    """Safely dereference pypdf IndirectObject references without infinite loops."""
    seen = visited if visited is not None else set()
    current = obj
    for _ in range(16):
        if isinstance(current, IndirectObject):
            key = (current.generation, current.idnum)
            marker = hash(key)
            if marker in seen:
                return None
            seen.add(marker)
            try:
                current = current.get_object()
            except Exception:
                return None
        else:
            break
    return current


def _collect_uris_from_pdf(reader: PdfReader) -> List[str]:
    """Collect ordinary document hyperlinks from page link annotations safely."""
    uris: List[str] = []
    seen: Set[str] = set()
    try:
        pages = list(reader.pages)
    except Exception:
        return uris

    for page in pages[:200]:
        annots = _resolve_obj(page.get("/Annots"))
        if not isinstance(annots, ArrayObject):
            continue
        for annot_ref in annots[:200]:
            annot = _resolve_obj(annot_ref)
            if not isinstance(annot, DictionaryObject):
                continue
            action = _resolve_obj(annot.get("/A"))
            if isinstance(action, DictionaryObject) and str(action.get("/S", "")) == "/URI":
                uri_val = str(action.get("/URI", "")).strip()
                if uri_val and uri_val not in seen:
                    seen.add(uri_val)
                    uris.append(uri_val)
                    if len(uris) >= 15:
                        return uris
    return uris


def _inspect_action_dict(
    action: Any,
    source_label: str,
    counts: Dict[str, int],
    findings: List[str],
) -> None:
    """Inspect an actual PDF action dictionary (/OpenAction, /AA entry, or /A)."""
    resolved = _resolve_obj(action)
    if not isinstance(resolved, DictionaryObject):
        return

    action_type = str(resolved.get("/S", "")).strip()
    if action_type in {"/JavaScript", "/JS"} or resolved.get("/JS") is not None:
        counts["js_actions"] += 1
        findings.append(f"PDF {source_label} triggers executable JavaScript action object.")
    elif action_type == "/Launch":
        counts["launch_actions"] += 1
        findings.append(f"PDF {source_label} contains /Launch action capable of invoking external programs.")
    elif action_type in {"/SubmitForm", "/ImportData"}:
        counts["submit_form_actions"] += 1
        findings.append(f"PDF {source_label} contains external form data action ({action_type}).")
    elif action_type == "/GoToR":
        counts["remote_goto_actions"] += 1
        findings.append(f"PDF {source_label} contains remote GoToR file navigation action.")
    elif action_type == "/URI" and source_label.startswith("catalog /OpenAction"):
        counts["auto_uri_actions"] += 1
        findings.append("PDF catalog /OpenAction automatically opens an external URI on document open.")

    # Nested /Next actions
    next_act = resolved.get("/Next")
    if isinstance(next_act, ArrayObject):
        for item in next_act[:10]:
            _inspect_action_dict(item, f"{source_label} /Next", counts, findings)
    elif next_act is not None:
        _inspect_action_dict(next_act, f"{source_label} /Next", counts, findings)


def _inspect_name_tree_has_entries(tree: Any) -> bool:
    """Return True if a PDF /Names tree (/JavaScript or /EmbeddedFiles) has named leaves."""
    resolved = _resolve_obj(tree)
    if not isinstance(resolved, DictionaryObject):
        return False
    names = _resolve_obj(resolved.get("/Names"))
    if isinstance(names, ArrayObject) and len(names) > 0:
        return True
    kids = _resolve_obj(resolved.get("/Kids"))
    if isinstance(kids, ArrayObject):
        for kid in kids[:50]:
            if _inspect_name_tree_has_entries(kid):
                return True
    return False


def analyze_pdf(data: bytes) -> Dict[str, Any]:
    """Inspect PDF catalog, action dictionaries, embedded files, and annotations without execution."""
    findings: List[str] = []
    warnings: List[str] = []

    has_header = data[:1024].lstrip().startswith(b"%PDF-")
    has_eof = b"%%EOF" in data[-4096:] if data else False

    object_count = len(_OBJ_RE.findall(data))
    stream_count = len(_STREAM_RE.findall(data))

    counts: Dict[str, int] = {
        "js_actions": 0,
        "auto_actions": 0,
        "launch_actions": 0,
        "embedded_files": 0,
        "submit_form_actions": 0,
        "remote_goto_actions": 0,
        "auto_uri_actions": 0,
    }

    is_encrypted = False
    page_count = 0
    valid_pdf_parse = False
    unable_to_analyze = False
    parse_error: str | None = None
    hyperlinks: List[str] = []
    has_metadata = False

    if not has_header:
        warnings.append("Missing valid %PDF- header; file could not be parsed as a PDF.")
        unable_to_analyze = True
    else:
        try:
            reader = PdfReader(io.BytesIO(data), strict=False)
            is_encrypted = bool(reader.is_encrypted)
            if is_encrypted:
                unable_to_analyze = True
                warnings.append(
                    "PDF is encrypted or password-protected; structural inspection could not be completed."
                )
            else:
                # Inspect trailer /Root catalog even for minimal test PDFs without /Pages
                root = _resolve_obj(reader.trailer.get("/Root"))
                has_catalog = isinstance(root, DictionaryObject)
                try:
                    page_count = len(reader.pages)
                except Exception:
                    page_count = 0

                if not has_catalog and page_count == 0:
                    unable_to_analyze = True
                    warnings.append("PDF catalog and pages could not be parsed (truncated or malformed PDF).")
                else:
                    valid_pdf_parse = True

                # Benign metadata / hyperlinks are recorded purely for context — NEVER flagged as threats
                try:
                    has_metadata = bool(reader.metadata)
                except Exception:
                    has_metadata = False
                hyperlinks = _collect_uris_from_pdf(reader)

                if isinstance(root, DictionaryObject):
                    if root.get("/Metadata") is not None:
                        has_metadata = True

                    open_action = root.get("/OpenAction")
                    if open_action is not None:
                        prev_risky = (
                            counts["js_actions"]
                            + counts["launch_actions"]
                            + counts["submit_form_actions"]
                            + counts["auto_uri_actions"]
                        )
                        _inspect_action_dict(open_action, "catalog /OpenAction", counts, findings)
                        after_risky = (
                            counts["js_actions"]
                            + counts["launch_actions"]
                            + counts["submit_form_actions"]
                            + counts["auto_uri_actions"]
                        )
                        # Only treat /OpenAction as risky auto-action when it invokes JS, Launch, etc.
                        # Simple page-destination arrays like [3 0 R /Fit] are standard navigation.
                        if after_risky > prev_risky:
                            counts["auto_actions"] += 1

                    catalog_aa = _resolve_obj(root.get("/AA"))
                    if isinstance(catalog_aa, DictionaryObject):
                        for trigger_name, sub_act in list(catalog_aa.items())[:20]:
                            before = counts["js_actions"] + counts["launch_actions"] + counts["submit_form_actions"]
                            _inspect_action_dict(sub_act, f"catalog /AA ({trigger_name})", counts, findings)
                            after = counts["js_actions"] + counts["launch_actions"] + counts["submit_form_actions"]
                            if after > before:
                                counts["auto_actions"] += 1

                    names_dict = _resolve_obj(root.get("/Names"))
                    if isinstance(names_dict, DictionaryObject):
                        if _inspect_name_tree_has_entries(names_dict.get("/JavaScript")):
                            counts["js_actions"] += 1
                            findings.append("PDF /Names /JavaScript tree contains embedded JavaScript entries.")
                        if _inspect_name_tree_has_entries(names_dict.get("/EmbeddedFiles")):
                            counts["embedded_files"] += 1
                            findings.append("PDF /Names /EmbeddedFiles tree contains attached file streams.")

                    if root.get("/RichMedia") is not None:
                        counts["embedded_files"] += 1
                        findings.append("PDF catalog references /RichMedia embedded content.")

                # Inspect page-level /AA, /Annots actions (ignoring benign /URI hyperlinks)
                for page_idx in range(min(page_count, 200)):
                    page = reader.pages[page_idx]
                    page_aa = _resolve_obj(page.get("/AA"))
                    if isinstance(page_aa, DictionaryObject):
                        for trigger_name, sub_act in list(page_aa.items())[:20]:
                            before = counts["js_actions"] + counts["launch_actions"] + counts["submit_form_actions"]
                            _inspect_action_dict(
                                sub_act, f"page {page_idx + 1} /AA ({trigger_name})", counts, findings
                            )
                            after = counts["js_actions"] + counts["launch_actions"] + counts["submit_form_actions"]
                            if after > before:
                                counts["auto_actions"] += 1

                    annots = _resolve_obj(page.get("/Annots"))
                    if isinstance(annots, ArrayObject):
                        for annot_ref in annots[:200]:
                            annot = _resolve_obj(annot_ref)
                            if not isinstance(annot, DictionaryObject):
                                continue
                            subtype = str(annot.get("/Subtype", ""))
                            if subtype == "/FileAttachment":
                                counts["embedded_files"] += 1
                                findings.append(
                                    f"Page {page_idx + 1} contains /FileAttachment annotation."
                                )
                            if annot.get("/A") is not None:
                                _inspect_action_dict(
                                    annot.get("/A"), f"page {page_idx + 1} annotation", counts, findings
                                )
                            annot_aa = _resolve_obj(annot.get("/AA"))
                            if isinstance(annot_aa, DictionaryObject):
                                for trigger_name, sub_act in list(annot_aa.items())[:10]:
                                    _inspect_action_dict(
                                        sub_act,
                                        f"page {page_idx + 1} annotation /AA ({trigger_name})",
                                        counts,
                                        findings,
                                    )
        except Exception as exc:
            parse_error = str(exc)
            # Strip binary/compressed streams before checking whether explicit PDF action dicts exist
            # (handles minimal synthetic PDFs lacking /Pages that pypdf fails to open as full docs).
            headerless_objects = _STREAM_RE.sub(b"", data)
            has_js_dict = bool(_STRUCTURAL_JS_ACTION_RE.search(headerless_objects))
            has_launch_dict = bool(_STRUCTURAL_LAUNCH_RE.search(headerless_objects))
            has_open_action = bool(_STRUCTURAL_OPEN_ACTION_RE.search(headerless_objects))
            has_embedded_dict = bool(_STRUCTURAL_EMBEDDED_RE.search(headerless_objects))

            if has_launch_dict or has_js_dict or has_embedded_dict:
                valid_pdf_parse = False
                if has_js_dict:
                    counts["js_actions"] += 1
                    findings.append("PDF object dictionary contains /S /JavaScript action syntax.")
                if has_open_action:
                    counts["auto_actions"] += 1
                    findings.append("PDF catalog contains /OpenAction trigger alongside action object.")
                if has_launch_dict:
                    counts["launch_actions"] += 1
                    findings.append("PDF object dictionary contains /Launch action.")
                if has_embedded_dict:
                    counts["embedded_files"] += 1
                    findings.append("PDF object dictionary contains /EmbeddedFiles stream entry.")
            else:
                unable_to_analyze = True
                warnings.append(f"PDF could not be parsed reliably ({parse_error}).")

    # Deduplicate findings cleanly while preserving order
    dedup_findings = list(dict.fromkeys(findings))

    if not has_eof and valid_pdf_parse:
        warnings.append("PDF file is missing standard trailing %%EOF marker (may still be readable).")

    if unable_to_analyze and not dedup_findings:
        structural_status = "unable_to_analyze"
    elif counts["launch_actions"] > 0 or (counts["js_actions"] > 0 and counts["auto_actions"] > 0):
        structural_status = "high_risk"
    elif (
        counts["js_actions"] > 0
        or counts["auto_actions"] > 0
        or counts["embedded_files"] > 0
        or counts["submit_form_actions"] > 0
        or counts["remote_goto_actions"] > 0
    ):
        structural_status = "suspicious"
    else:
        structural_status = "clean"

    if not hyperlinks:
        # Collect plain HTTP(S) URLs strictly for analyst visibility without ever treating them as risk
        raw_uris = [u.decode("utf-8", errors="ignore") for u in _URI_RE.findall(data[:131072])]
        hyperlinks = list(dict.fromkeys(raw_uris))[:15]

    return {
        "analyzer": "pdf",
        "valid_structure": valid_pdf_parse,
        "structural_status": structural_status,
        "unable_to_analyze": unable_to_analyze and not dedup_findings,
        "findings": dedup_findings,
        "warnings": warnings,
        "page_count": page_count,
        "object_count": object_count,
        "stream_count": stream_count,
        "is_encrypted": is_encrypted,
        "has_metadata": has_metadata,
        "javascript_detected": counts["js_actions"] > 0,
        "auto_action_detected": counts["auto_actions"] > 0,
        "launch_detected": counts["launch_actions"] > 0,
        "embedded_files_detected": counts["embedded_files"] > 0,
        "embedded_uris_count": len(hyperlinks),
        "embedded_uris_sample": hyperlinks[:10],
        "action_counts": counts,
    }
