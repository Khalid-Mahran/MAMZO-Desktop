"""Step 7 of lecture 4 (Packing and Entropy). Produces indicators, not a verdict."""
from app.services.static_analysis.entropy import is_sampled, shannon


def assess(data: bytes, structure: dict | None) -> dict:
    indicators = []
    for s in (structure or {}).get("sections", []):
        if s["high_entropy"]:
            indicators.append(
                {
                    "type": "high_section_entropy",
                    "section": s["name"],
                    "detail": f"entropy {s['entropy']} > 7.0 (lecture 4 threshold)",
                }
            )
        if s["packer_name_match"]:
            indicators.append(
                {"type": "packer_section_name", "section": s["name"], "detail": "section name used by UPX"}
            )
    return {
        "overall_entropy": shannon(data),
        "entropy_note": "estimated from 16 evenly spaced 4 MB windows (large file)" if is_sampled(len(data)) else "all bytes counted",
        "indicators": indicators,
        "assessment": "indicators present: confirm with a packer detector (e.g. Detect-It-Easy)"
        if indicators
        else "no packing indicators found by these checks",
    }
