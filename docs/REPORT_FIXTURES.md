# Report Fixture Authoring Guide

This guide explains how to create and maintain test fixtures for the report-generation pipeline.

The examples use synthetic data only. Never use real scan results, credentials, customer information, or data from systems you do not own or have explicit permission to test.

## 1. Where report fixtures live

The main report-generation tests are located at:

- `backend/tests/test_report.py` — PDF generation, HTML escaping, risk and severity badges, confidence display, filename safety, and database storage.
- `backend/tests/test_report_strategy.py` — report strategy and related classification behavior.

The report template is located at:

- `backend/reports/templates/report.html`

The report generator is located at:

- `backend/reports/generator.py`

Before adding a fixture, inspect the existing helpers and tests. Prefer extending an existing helper over introducing a second fixture with the same purpose.

## 2. Existing fixture helpers

`test_report.py` provides three reusable helpers.

### `_make_scan()`

Creates a synthetic scan object using `MagicMock`.

```python
def _make_scan(domain='demo-target.example', risk_score=55):
    scan = MagicMock()
    scan.id = uuid.uuid4()
    scan.domain = domain
    scan.completed_at = datetime(
        2026, 6, 26, 15, 42, 0, tzinfo=timezone.utc
    )
    scan.started_at = scan.completed_at
    scan.risk_score = risk_score
    return scan
```

Use this helper when a test needs a scan-like object without creating a database record.

### `_make_analysis()`

Creates the analysis dictionary consumed by the report generator.

```python
def _make_analysis(
    risk_score=55,
    executive_summary=None,
    findings=None
):
    return {
        'risk_score': risk_score,
        'executive_summary': executive_summary or 'Test scan complete.',
        'findings': findings or [],
        'total_critical': 0,
        'total_high': 0,
        'total_medium': 0,
        'total_low': 0,
        'total_informational': 0,
        'scan_metadata': {
            'timestamp': '2026-06-26T15:42:00+00:00',
            'tool_versions': {'nmap': 'Nmap 7.98'},
        },
    }
```

Use this helper as the starting point for report input. Modify individual fields when testing missing values, unusual values, or specific finding combinations.

### `_finding()`

Creates a synthetic finding dictionary.

```python
def _finding(
    title='Test finding',
    severity='High',
    evidence='test evidence',
    cvss=7.5,
    owasp='A05:2021',
    cve=None,
    remediation='Fix it.'
):
    return {
        'title': title,
        'severity': severity,
        'cvss_score': cvss,
        'cvss_vector': None,
        'owasp_category': owasp,
        'cve_reference': cve,
        'evidence': evidence,
        'remediation': remediation,
        'priority': 2,
        'module': 'headers',
        'description': title,
    }
```

Use this helper to create findings with controlled attributes. Override only the fields relevant to the behavior being tested.

## 3. Recommended fixture practices

### Use synthetic and deterministic values

Prefer reserved example domains, fixed timestamps, predictable titles, and controlled evidence strings.

Avoid:

- Real hostnames or IP addresses.
- Actual credentials, session tokens, or API keys.
- Production scan output.
- Values that depend on the current time.
- External network requests.

A test should produce the same result regardless of the machine or environment running it.

### Keep fixtures small and focused

A fixture should contain only the data needed for the behavior under test.

For example, a test for severity rendering does not need a large collection of unrelated findings. Use `_finding(severity='Critical')` and change the severity for the next case.

### Exercise boundary conditions

Report fixtures should cover more than the normal successful path.

Existing tests provide examples of useful edge cases:

- No findings.
- Many findings across severity levels.
- Missing risk score.
- Missing executive summary.
- HTML-like text in finding titles or evidence.
- Unknown severity values.
- Risk scores at classification boundaries.
- Different confidence levels.
- Special characters in domain names.
- Database storage failures.

When adding new behavior, consider its empty, missing, malformed, and boundary-value cases where relevant.

## 4. Security-sensitive fixture data

Report content can contain scanner-controlled or target-controlled strings. Treat these values as untrusted input.

For example, a synthetic finding can contain:

```python
finding = _finding(
    title='<b>Test</b> injection',
    evidence='<script>alert(1)</script>',
)
```

Tests should verify that such values are rendered safely as text rather than interpreted as HTML.

Do not remove or weaken escaping assertions merely to make a fixture pass. If a test exposes unsafe rendering, investigate the template and generator behavior.

## 5. What to assert

Prefer assertions that verify externally observable behavior rather than implementation details.

Examples from the existing tests include:

| Area | Useful assertion |
|---|---|
| PDF generation | Output is bytes and begins with the `%PDF` signature |
| Empty findings | A valid PDF is still generated |
| Multiple findings | Generation completes without an exception |
| Missing summary | The documented fallback text appears |
| HTML escaping | User-controlled content appears as text |
| Risk badges | The expected risk classification is rendered |
| Severity badges | Severity values map to the expected badge |
| Confidence display | Confirmed, probable, and unverified tiers are represented correctly |
| Finding order | Confidence tier takes precedence over priority and CVSS |
| Filename safety | Special characters do not create unsafe filenames |
| Database storage | Storage is skipped, performed, or fails as expected |

When testing rendered PDF content, the existing tests use `pdfplumber` to extract text from the generated PDF.

When testing the template directly, follow the existing Jinja2 setup and enable HTML autoescaping.

## 6. Running the report tests

From the repository root, run:

```powershell
cd backend
python -m pytest tests/test_report.py -v
```

To run the related report strategy tests:

```powershell
python -m pytest tests/test_report_strategy.py -v
```

To run the complete backend test suite:

```powershell
python -m pytest tests
```

Some backend tests require Redis to be available locally. Check the repository's `AGENTS.md` and `CONTRIBUTING.md` for environment setup requirements.

## 7. Before submitting a fixture change

- [ ] Reuse the existing fixture helpers where practical.
- [ ] Use synthetic, deterministic values.
- [ ] Keep each fixture focused on the behavior being tested.
- [ ] Include relevant edge cases and boundary values.
- [ ] Preserve HTML escaping and other security assertions.
- [ ] Avoid real scan data, secrets, and external network dependencies.
- [ ] Run the targeted report tests.
- [ ] Run `git diff --check` before committing.

The goal is to make report tests reproducible, understandable, and safe to run locally and in CI.