"""
aggregator verification tests - dedup, response-fingerprint collapse (Fix 2),
finding_id assignment.

Run with:
    cd backend && python3 -m pytest tests/test_aggregator.py -v
"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

from analysis.aggregator import aggregate, _collapse_response_fingerprints


def _enum_finding(i, status=403, size=33810):
    return {
        'module': 'enumeration', 'tool': 'ffuf', 'type': 'exposed_path_403',
        'title': f'Path /{i} returned HTTP {status}',
        'evidence': f'GET https://example.com/{i} -> {status} ({size} bytes)',
        'severity': 'Informational', 'cvss': 0.0, 'target': 'example.com',
        'found_by': ['enumeration'], 'http_status': status, 'http_size': size,
    }


class TestFingerprintCollapse:

    def test_over_5_similar_findings_collapse_to_one(self):
        findings = [_enum_finding(i) for i in range(100)]
        result = _collapse_response_fingerprints(findings)
        assert len(result) == 1
        assert result[0]['details']['matched_paths']
        assert len(result[0]['details']['matched_paths']) == 100
        assert '100 paths' in result[0]['title']
        assert 'similar HTTP' in result[0]['title']

    def test_5_or_fewer_stay_individual(self):
        findings = [_enum_finding(i) for i in range(5)]
        result = _collapse_response_fingerprints(findings)
        assert len(result) == 5

    def test_6_findings_collapse(self):
        findings = [_enum_finding(i) for i in range(6)]
        result = _collapse_response_fingerprints(findings)
        assert len(result) == 1

    def test_different_status_codes_dont_group_together(self):
        findings = [_enum_finding(i, status=403) for i in range(10)] + \
                   [_enum_finding(i, status=200) for i in range(10, 20)]
        result = _collapse_response_fingerprints(findings)
        assert len(result) == 2  # two separate collapsed groups

    def test_same_response_shape_on_different_targets_stays_separate(self):
        first = [_enum_finding(i) for i in range(6)]
        second = [dict(_enum_finding(i + 6), target='other.example') for i in range(6)]
        result = _collapse_response_fingerprints(first + second)
        assert len(result) == 2
        assert {f['target'] for f in result} == {'example.com', 'other.example'}

    def test_findings_without_http_data_are_left_ungrouped(self):
        findings = [
            {'type': 'open_port', 'title': 'Port 22', 'evidence': 'x',
             'severity': 'Info', 'found_by': ['recon']}
            for _ in range(20)
        ]
        result = _collapse_response_fingerprints(findings)
        assert len(result) == 20  # no http_status/http_size - never grouped

    def test_collapsed_finding_preserves_type_and_severity(self):
        findings = [_enum_finding(i) for i in range(10)]
        result = _collapse_response_fingerprints(findings)
        assert result[0]['type'] == 'exposed_path_403'
        assert result[0]['http_status'] == 403
        assert result[0]['module'] == 'enumeration'

    def test_collapsed_finding_merges_found_by(self):
        findings = [_enum_finding(i) for i in range(6)]
        findings[0]['found_by'] = ['enumeration', 'nikto']
        result = _collapse_response_fingerprints(findings)
        assert set(result[0]['found_by']) == {'enumeration', 'nikto'}


class TestAggregateEndToEnd:

    def test_demo_target_example_style_flood_collapses(self):
        """Regression test for the reported bug: 4636 similar-signature
        403 findings from one module should not survive aggregation intact."""
        flood = [_enum_finding(i) for i in range(4636)]
        other = [{
            'module': 'ssl_tls', 'tool': 'sslscan', 'type': 'tls10_enabled',
            'title': 'TLS 1.0 enabled', 'evidence': 'TLS 1.0 is enabled',
            'severity': 'High', 'cvss': 0.0, 'target': 'example.com',
            'found_by': ['ssl_tls'],
        }]
        result = aggregate([flood, other])
        assert result['total'] < 10  # collapsed to a handful of findings, not 4637
        assert all('finding_id' in f for f in result['findings'])

    def test_finding_ids_are_unique_and_sequential(self):
        findings = [_enum_finding(i, status=200 + (i % 3)) for i in range(3)]
        result = aggregate([findings])
        ids = [f['finding_id'] for f in result['findings']]
        assert len(ids) == len(set(ids))
        assert ids == [f'f{i}' for i in range(len(ids))]

    def test_distinct_evidence_after_shared_prefix_is_not_merged(self):
        common = 'GET https://fixture.example/' + 'a' * 100
        first = {'type': 'exposed_path', 'target': 'fixture.example',
                 'evidence': common + '/one', 'severity': 'Low',
                 'found_by': ['enumeration']}
        second = dict(first, evidence=common + '/two')
        assert aggregate([[first, second]])['total'] == 2

    def test_same_evidence_on_different_targets_is_not_merged(self):
        first = {'type': 'missing_hsts', 'target': 'one.example',
                 'evidence': 'HSTS header missing', 'severity': 'Low',
                 'found_by': ['headers']}
        second = dict(first, target='two.example')
        assert aggregate([[first, second]])['total'] == 2

    def test_exact_duplicate_across_modules_still_merges_found_by(self):
        f1 = {'module': 'zap', 'tool': 'zap', 'type': 'zap_1', 'title': 'X',
              'evidence': 'same evidence', 'severity': 'Medium', 'cvss': 5.0,
              'target': 'example.com', 'found_by': ['webscan']}
        f2 = dict(f1, module='nikto', found_by=['webscan'])
        result = aggregate([[f1], [f2]])
        assert result['total'] == 1
        assert set(result['findings'][0]['found_by']) == {'webscan'}

    def test_merging_found_by_does_not_mutate_input_observations(self):
        """Regression: aggregate() shallow-copied the first observation, so
        merging a duplicate's sources appended into the caller's found_by list."""
        first = {'type': 'missing_hsts', 'target': 'example.com',
                 'evidence': 'HSTS header missing', 'severity': 'Low',
                 'found_by': ['headers']}
        second = {'type': 'missing_hsts', 'target': 'example.com',
                  'evidence': 'HSTS header missing', 'severity': 'Low',
                  'found_by': ['nikto']}
        result = aggregate([[first], [second]])
        assert set(result['findings'][0]['found_by']) == {'headers', 'nikto'}
        assert first['found_by'] == ['headers']
        assert second['found_by'] == ['nikto']
        # Replaying the same inputs yields the same merged result.
        replay = aggregate([[first], [second]])
        assert replay['findings'][0]['found_by'] == result['findings'][0]['found_by']


class TestMalformedModuleResults:

    def test_null_findings_and_invalid_tool_versions_preserve_valid_findings(self):
        valid_finding = {
            'module': 'headers', 'tool': 'requests', 'type': 'missing_hsts',
            'title': 'Missing HSTS', 'evidence': 'HSTS missing',
            'severity': 'Low', 'target': 'example.com', 'found_by': ['headers'],
        }
        other_valid = dict(
            valid_finding,
            module='ssl_tls', type='tls10_enabled', evidence='TLS 1.0',
            found_by=['ssl_tls'],
        )
        valid_env = {
            'module': 'headers', 'status': 'success', 'findings': [valid_finding],
            'tool_versions': {'requests': '2.32'}, 'finding_count': 1,
            'duration_seconds': 0.4, 'error': None,
        }
        null_findings_env = {
            'module': 'recon', 'status': 'success', 'findings': None,
            'tool_versions': {}, 'duration_seconds': 0.2, 'error': None,
        }
        bad_versions_env = {
            'module': 'ssl_tls', 'status': 'success', 'findings': [other_valid],
            'tool_versions': ['not-a-dict'], 'finding_count': 1,
            'duration_seconds': 0.3, 'error': None,
        }
        bad_version_val_env = {
            'module': 'nuclei', 'status': 'success', 'findings': [],
            'tool_versions': {'nuclei': 123, 'goodtool': '1.0'},
            'finding_count': 0, 'duration_seconds': 0.1, 'error': None,
        }
        legacy_list = [dict(
            valid_finding, module='owasp', type='xss', evidence='reflected',
            found_by=['owasp'],
        )]

        result = aggregate([
            valid_env, null_findings_env, bad_versions_env,
            bad_version_val_env, legacy_list, 'not-an-envelope',
        ])

        # Valid findings from valid, bad-version, and legacy results all survive.
        assert result['total'] == 3
        assert result['scan_metadata']['tool_versions'] == {
            'requests': '2.32',
            'goodtool': '1.0',
        }

        by_mod = {m['module']: m for m in result['module_execution']}
        assert by_mod['headers']['status'] == 'success'
        assert by_mod['headers']['error'] is None
        assert by_mod['recon']['status'] == 'failed'
        assert 'NoneType' in by_mod['recon']['error']
        assert by_mod['ssl_tls']['status'] == 'failed'
        assert 'tool_versions' in by_mod['ssl_tls']['error']
        assert by_mod['nuclei']['status'] == 'failed'
        assert 'tool_versions' in by_mod['nuclei']['error']
        assert by_mod['unknown']['status'] == 'failed'

    def test_non_finite_duration_seconds_records_error_and_keeps_valid_findings(self):
        import math

        valid_finding = {
            'module': 'headers', 'tool': 'requests', 'type': 'missing_hsts',
            'title': 'Missing HSTS', 'evidence': 'HSTS missing',
            'severity': 'Low', 'target': 'example.com', 'found_by': ['headers'],
        }
        nan_env = {
            'module': 'recon', 'status': 'success', 'findings': [valid_finding],
            'tool_versions': {}, 'finding_count': 1,
            'duration_seconds': float('nan'), 'error': None,
        }
        inf_env = {
            'module': 'webscan', 'status': 'success', 'findings': [],
            'tool_versions': {}, 'finding_count': 0,
            'duration_seconds': float('inf'), 'error': None,
        }
        neg_inf_env = {
            'module': 'nuclei', 'status': 'success', 'findings': [],
            'tool_versions': {}, 'finding_count': 0,
            'duration_seconds': float('-inf'), 'error': None,
        }
        valid_sibling = {
            'module': 'owasp', 'status': 'success',
            'findings': [dict(
                valid_finding, module='owasp', type='xss', evidence='reflected',
                found_by=['owasp'],
            )],
            'tool_versions': {}, 'finding_count': 1,
            'duration_seconds': 1.25, 'error': None,
        }

        result = aggregate([nan_env, inf_env, neg_inf_env, valid_sibling])
        assert result['total'] == 2

        by_mod = {m['module']: m for m in result['module_execution']}
        for mod_name in ('recon', 'webscan', 'nuclei'):
            assert by_mod[mod_name]['status'] == 'failed'
            assert 'duration_seconds' in by_mod[mod_name]['error']
            assert math.isfinite(by_mod[mod_name]['duration_seconds'])
            assert by_mod[mod_name]['duration_seconds'] == 0.0
        assert by_mod['owasp']['status'] == 'success'
        assert by_mod['owasp']['duration_seconds'] == 1.25


if __name__ == '__main__':
    pytest.main([__file__, '-v'])
