"""Layered detection pipeline combining validation, signatures, structural analyzers, and ML."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List

from backend.app.services.analyzers.file_type_detector import detect_file_type
from backend.app.services.ml_service import MLInferenceService
from backend.app.services.signature_engine import SignatureEngine

RISK_RANK = {
    "Clean (no threats detected)": 0,
    "Unable to Analyze": 0,
    "Suspicious": 1,
    "High Risk": 2,
    "Critical": 3,
}


def _escalate(current: str, candidate: str) -> str:
    return candidate if RISK_RANK.get(candidate, 0) > RISK_RANK.get(current, 0) else current


class LayeredDetectionPipeline:
    """Runs the 6-stage static analysis pipeline cleanly without ever executing files."""

    def __init__(
        self,
        ml_service: MLInferenceService,
        signature_engine: SignatureEngine,
    ) -> None:
        self._ml = ml_service
        self._signatures = signature_engine

    def analyze(self, file_path: Path, display_filename: str, max_bytes: int) -> Dict[str, Any]:
        with file_path.open("rb") as handle:
            data = handle.read(max_bytes)
        return self.analyze_bytes(data=data, display_filename=display_filename, file_path=file_path)

    def analyze_bytes(
        self,
        data: bytes,
        display_filename: str,
        file_path: Path | None = None,
    ) -> Dict[str, Any]:
        # Layer 1: File type & extension/signature validation
        type_info = detect_file_type(data, filename=display_filename)
        detected_type = type_info["detected_type"]
        extension_mismatch = type_info["extension_mismatch"]

        # Layer 2 & 3: Signature-based scanning (YARA + optional ClamAV), independent of ML
        sig_result = self._signatures.scan_bytes_and_file(data=data, file_path=file_path)

        # Layer 4 & 5: File-specific structural analyzer + ML prediction (PE only)
        structural_result: Dict[str, Any]
        ml_result: Dict[str, Any] = {
            "applicable": False,
            "model_name": "EMBER-2018 Calibrated RandomForest (PE only)",
            "probability": None,
            "risk_band": "Not Applicable",
            "reason": f"PE-trained ML model is not applied to {detected_type} files.",
            "thresholds": self._ml.thresholds,
        }

        if detected_type == "PE":
            pe_out = self._ml.analyze_pe_bytes(data)
            pe_struct = pe_out["pe_structure"]
            pe_findings = list(pe_struct.get("warnings", []))
            struct_status = "clean"
            if not pe_struct.get("valid_pe"):
                struct_status = "suspicious"
            elif any("RWX" in w for w in pe_findings):
                struct_status = "high_risk"
            elif pe_findings:
                struct_status = "suspicious"

            structural_result = {
                "analyzer": "pe",
                "valid_structure": pe_struct.get("valid_pe", False),
                "structural_status": struct_status,
                "findings": pe_findings,
                "warnings": [],
                "details": {
                    "is_64bit": pe_struct.get("is_64bit"),
                    "is_dll": pe_struct.get("is_dll"),
                    "has_signature": pe_struct.get("has_signature"),
                    "sections": pe_struct.get("sections", [])[:15],
                    "imported_dlls": pe_struct.get("imported_dlls", [])[:15],
                    "suspicious_apis": pe_struct.get("suspicious_apis", []),
                    "export_count": pe_struct.get("export_count", 0),
                },
            }
            ml_result = {
                "applicable": pe_out["applicable"],
                "model_name": pe_out["model_name"],
                "probability": pe_out["probability"],
                "risk_band": pe_out["risk_band"],
                "reason": pe_out["reason"],
                "thresholds": pe_out["thresholds"],
            }
        elif detected_type == "PDF":
            from backend.app.services.analyzers.pdf_analyzer import analyze_pdf

            structural_result = analyze_pdf(data)
        elif detected_type in {"DOCX", "DOC"}:
            from backend.app.services.analyzers.office_analyzer import analyze_office_document

            structural_result = analyze_office_document(data, expected_type=detected_type)
        elif detected_type == "ZIP":
            from backend.app.services.analyzers.zip_analyzer import analyze_zip

            structural_result = analyze_zip(data)
        elif detected_type in {"PNG", "JPEG", "GIF"}:
            from backend.app.services.analyzers.text_image_analyzer import analyze_image

            structural_result = analyze_image(data, detected_type=detected_type)
        elif detected_type == "TEXT":
            from backend.app.services.analyzers.text_image_analyzer import analyze_text

            structural_result = analyze_text(data)
        else:
            structural_result = {
                "analyzer": "generic",
                "valid_structure": False,
                "structural_status": "suspicious" if extension_mismatch else "clean",
                "findings": (
                    ["Declared extension does not match detected binary content."]
                    if extension_mismatch
                    else []
                ),
                "warnings": ["Unrecognized binary format; no format-specific parser available."],
            }

        # Layer 6: Final risk assessment (strictly evidence-based; ML alone never labels "confirmed malware")
        final_category = "Clean (no threats detected)"
        reasons: List[str] = []
        confirmed_indicators = False
        suspicious_indicators = False
        unable_to_analyze = False

        # 6a. Signature hits (ClamAV only trusted when available AND signature DB is not outdated)
        clamav_info = sig_result.get("clamav", {})
        clamav_usable = bool(clamav_info.get("available")) and clamav_info.get("outdated") is not True
        if clamav_usable and clamav_info.get("infected"):
            final_category = _escalate(final_category, "Critical")
            confirmed_indicators = True
            reasons.append(f"ClamAV matched signature: {clamav_info.get('signature_name')}")

        for ymatch in sig_result.get("yara_matches", []):
            sev = str(ymatch.get("severity", "medium")).lower()
            if sev == "critical":
                final_category = _escalate(final_category, "Critical")
                confirmed_indicators = True
            elif sev == "high":
                final_category = _escalate(final_category, "High Risk")
                confirmed_indicators = True
            else:
                final_category = _escalate(final_category, "Suspicious")
                suspicious_indicators = True
            reasons.append(f"YARA rule '{ymatch['rule']}': {ymatch.get('description', '')}")

        # 6b. Extension vs magic-byte mismatch
        if extension_mismatch:
            if detected_type == "PE":
                final_category = _escalate(final_category, "High Risk")
                confirmed_indicators = True
                reasons.append(
                    f"Executable PE content disguised with '{type_info['declared_extension']}' extension."
                )
            else:
                final_category = _escalate(final_category, "Suspicious")
                suspicious_indicators = True
                reasons.append(
                    f"File extension '{type_info['declared_extension']}' mismatches detected {detected_type} content."
                )

        # 6c. Structural analysis findings
        s_status = structural_result.get("structural_status", "clean")
        if s_status == "high_risk":
            final_category = _escalate(final_category, "High Risk")
            confirmed_indicators = True
        elif s_status == "suspicious":
            final_category = _escalate(final_category, "Suspicious")
            suspicious_indicators = True
        elif s_status == "unable_to_analyze":
            unable_to_analyze = True
        reasons.extend(structural_result.get("findings", []))

        # 6d. ML risk assessment (for PE files only; high ML probability escalates at most to High Risk,
        # never Critical / Confirmed Threat without a reliable signature or severe structural indicator)
        if ml_result["applicable"] and ml_result["probability"] is not None:
            prob = ml_result["probability"]
            if ml_result["risk_band"] == "High Risk":
                final_category = _escalate(final_category, "High Risk")
                suspicious_indicators = True
                reasons.append(
                    f"EMBER Random Forest assigned elevated PE risk probability ({prob * 100:.1f}%)."
                )
            elif ml_result["risk_band"] == "Suspicious":
                final_category = _escalate(final_category, "Suspicious")
                suspicious_indicators = True
                reasons.append(
                    f"EMBER Random Forest flagged moderate PE anomaly probability ({prob * 100:.1f}%)."
                )

        if unable_to_analyze and not confirmed_indicators and not suspicious_indicators:
            final_category = "Unable to Analyze"
            threat_status = "Unable to Analyze"
            verdict = "Unable to Analyze"
            struct_warnings = structural_result.get("warnings", [])
            reasons.extend(struct_warnings)
            assessment_summary = (
                " ".join(struct_warnings)
                if struct_warnings
                else "Unable to Analyze — file is encrypted, corrupted, or uses an unsupported structure."
            )
            should_quarantine = False
        elif final_category == "Clean (no threats detected)":
            threat_status = "Clean"
            verdict = "Clean"
            assessment_summary = (
                "Clean — no threats detected by available static, structural, or signature checks. "
                "This is not an absolute guarantee that a file is safe."
            )
            should_quarantine = False
        elif confirmed_indicators:
            threat_status = "Confirmed Threat"
            verdict = "Confirmed Threat"
            assessment_summary = " ".join(reasons) if reasons else f"Flagged as {final_category}."
            should_quarantine = True
        else:
            threat_status = "Suspicious"
            verdict = "Suspicious"
            assessment_summary = " ".join(reasons) if reasons else "Flagged as Suspicious for further inspection."
            should_quarantine = True

        reasons = list(dict.fromkeys(reasons))
        return {
            "detected_file_type": detected_type,
            "detected_mime": type_info["detected_mime"],
            "extension_mismatch": extension_mismatch,
            "signature_result": sig_result,
            "structural_result": structural_result,
            "ml_result": ml_result,
            "ml_probability": ml_result["probability"] if ml_result["probability"] is not None else 0.0,
            "risk_level": final_category,
            "verdict": verdict,
            "threat_status": threat_status,
            "should_quarantine": should_quarantine,
            "reasons": reasons,
            "assessment_summary": assessment_summary,
            "prototype_notice": self._ml.prototype_notice,
        }
