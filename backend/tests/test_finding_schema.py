"""Regression coverage for finding provenance in API responses."""
import json

from schemas import FindingSchema, FindingsResponse


def _finding():
    return {
        'title': 'Synthetic finding',
        'severity': 'High',
        'cvss_score': 7.0,
        'evidence': 'Synthetic evidence',
        'remediation': 'Review the configuration.',
        'priority': 2,
        'module': 'owasp',
    }


def test_findings_response_preserves_sources():
    sources = ['owasp-zap', 'nuclei']
    response = FindingsResponse(
        executive_summary='', risk_score=0,
        total_critical=0, total_high=1, total_medium=0,
        total_low=0, total_informational=0,
        findings=[FindingSchema(**_finding(), found_by=sources)],
    )

    assert json.loads(response.model_dump_json())['findings'][0]['found_by'] == sources


def test_legacy_finding_accepts_missing_sources():
    finding = FindingSchema(**_finding())
    assert finding.found_by is None
    assert json.loads(finding.model_dump_json())['module'] == 'owasp'
