"""Shared findings utilities for diff and merge.

Centralises finding ID extraction, loading, and semantic grouping
to avoid duplication across diff.py, merge.py, and coverage.
"""

from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from core.json import load_json
from core.logging import get_logger

logger = get_logger()


def get_finding_id(finding: Dict[str, Any]) -> Optional[str]:
    """Extract finding ID, checking both 'id' and 'finding_id' fields."""
    return finding.get("id") or finding.get("finding_id")


def dedup_key(finding: Dict[str, Any]) -> Tuple[str, str, int]:
    """Dedup key for a finding: (file, function, line). More stable than ID."""
    return (finding.get("file", ""), finding.get("function", ""), finding.get("line") or 0)


def group_key(finding: Dict[str, Any]) -> Tuple[str, str, str]:
    """Semantic group key: (file, function, vuln_type).

    Findings with the same group key are likely the same logical bug
    (e.g. TOCTOU check at line 7 and use at line 10).
    """
    return (
        finding.get("file", ""),
        finding.get("function", ""),
        finding.get("vuln_type", ""),
    )


def group_findings(findings: List[Dict[str, Any]]) -> Dict[Tuple, List[Dict[str, Any]]]:
    """Group findings by (file, function, vuln_type).

    Returns:
        Dict mapping group_key -> list of findings in that group.
        Single-finding groups represent unique vulns.
        Multi-finding groups represent one logical vuln with multiple locations.
    """
    groups: Dict[Tuple, List[Dict[str, Any]]] = defaultdict(list)
    for f in findings:
        groups[group_key(f)].append(f)
    return dict(groups)


def count_vulns(findings: List[Dict[str, Any]]) -> int:
    """Count logical vulns (semantic groups) rather than raw findings."""
    return len(group_findings(findings))


def _findings_list(data: Any) -> List[Dict[str, Any]]:
    """Extract the findings list from a loaded JSON payload (bare list, or a
    dict under ``findings`` / ``results``)."""
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        return data.get("findings") or data.get("results") or []
    return []


def _normalise_orchestrated(f: Dict[str, Any]) -> Dict[str, Any]:
    """Map /agentic ``orchestrated_report.json`` field names onto the common
    finding schema so dedup/group/render work unchanged.

    The analysis pipeline emits ``file_path`` / ``start_line``; the project
    view keys on ``file`` / ``line`` (dedup, grouping) and reads
    ``cvss_score_estimate`` + the ``is_exploitable`` / ``is_true_positive`` /
    ``status`` verdict fields (already native to this schema) for display.
    Only the location aliases need bridging. Mutates the freshly-loaded dict
    in place (no shared state).
    """
    if not f.get("file") and f.get("file_path"):
        f["file"] = f["file_path"]
    if not f.get("line") and f.get("start_line"):
        f["line"] = f["start_line"]
    return f


def load_findings_from_dir(run_dir: Path) -> List[Dict[str, Any]]:
    """Load a run directory's normalised findings list.

    Source precedence (first present wins — never merged, so no
    double-counting within a run):

    1. Top-level ``findings.json`` — authoritative when present (even if
       empty: 0 findings is a valid result, not a signal to fall back).
    2. ``orchestrated_report.json`` — /agentic's richest artefact: every
       scanned finding PLUS the analysed verdicts (``is_exploitable``,
       ``cvss_score_estimate``, resolved ``vuln_type``, ``status``), so the
       project view shows Exploitable/Confirmed/False-Positive + CVSS
       instead of a flat "Other / Unconfirmed". Field names are bridged to
       the common schema by :func:`_normalise_orchestrated`.
    3. ``validation/findings.json`` — the /validate phase's finding set
       (basic ``status``), a fallback for runs without an orchestrated
       report.

    Without (2)/(3) the unified project view (``/project findings`` /
    ``report`` / ``diff`` / ``merge`` / ``correlate``) reported "No
    findings" for every agentic run despite real results, because those
    runs never write a top-level ``findings.json``. Mirrors the
    ``sca/findings.json`` subdir precedent in
    :func:`load_sca_findings_from_dir`.
    """
    data = load_json(run_dir / "findings.json")
    if data is not None:
        return _findings_list(data)

    data = load_json(run_dir / "orchestrated_report.json")
    if data is not None:
        return [_normalise_orchestrated(f) for f in _findings_list(data)]

    data = load_json(run_dir / "validation" / "findings.json")
    if data is not None:
        return _findings_list(data)

    logger.debug(
        f"No findings (top-level / orchestrated / validation) in {run_dir}"
    )
    return []


def load_sca_findings_from_dir(run_dir: Path) -> List[Dict[str, Any]]:
    """Load SCA findings from a run's ``sca/findings.json`` subdir.

    ``/sca`` and ``/agentic`` write dependency findings to
    ``<run_dir>/sca/findings.json`` (a bare list of rows) rather than the
    top-level ``findings.json`` that :func:`load_findings_from_dir` reads,
    so the unified project view never saw them. The rows are already
    normalised to the common finding shape (``id`` / ``file`` = manifest
    path / ``function`` = package name / ``line`` / ``severity`` /
    ``vuln_type`` = ``sca:<class>:<kind>``), so they group, dedup, and
    render through the same machinery — they're only *discovered*
    separately. Kept distinct from :func:`load_findings_from_dir` so
    correlate / merge_runs / run-summary keep their code-finding scope;
    the findings view opts in explicitly.
    """
    data = load_json(run_dir / "sca" / "findings.json")
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        return data.get("findings") or data.get("results") or []
    return []


def merge_sca_findings(run_dirs: List[Path]) -> List[Dict[str, Any]]:
    """Collect + dedup SCA findings across runs.

    Dedup by stable finding id, falling back to ``dedup_key``
    (file, function, line). ``run_dirs`` is ordered (later overrides
    earlier), so the latest run's copy of a recurring finding wins —
    matching :func:`core.project.merge.merge_findings` semantics for
    code findings.
    """
    merged: Dict[Any, Dict[str, Any]] = {}
    for run_dir in run_dirs:
        for finding in load_sca_findings_from_dir(Path(run_dir)):
            # SCA rows always carry a stable finding_id, so the fallback
            # is for malformed/legacy rows only. Use group_key (includes
            # vuln_type), NOT dedup_key (file, function, line) — every SCA
            # row has line=0 and file=manifest, so dedup_key would collide
            # distinct findings on the same package (a slopsquat AND a CVE
            # on `lodash` share ("package.json","lodash",0)). group_key
            # keeps them distinct via the sca:<class>:<kind> vuln_type.
            key = get_finding_id(finding) or group_key(finding)
            merged[key] = finding
    return list(merged.values())
