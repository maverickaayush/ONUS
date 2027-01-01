"""Versioned, offline confidence fixtures with explicit expected labels."""
import json
from pathlib import Path
from unittest.mock import Mock

import pytest

from analysis.verifier import verify_open_redirect, verify_sensitive_file_exposure

DATA = json.loads((Path(__file__).parent / 'fixtures' / 'verification_cases.json').read_text())
VERIFIERS = {
    'open_redirect': verify_open_redirect,
    'sensitive_file': verify_sensitive_file_exposure,
}


@pytest.mark.parametrize('case', DATA['cases'], ids=lambda case: case['id'])
def test_verification_fixture(case):
    assert DATA['schema_version'] == 1
    response = Mock()
    response.status_code = case['response']['status']
    response.text = case['response'].get('text', '')
    response.headers = {'Location': case['response'].get('location', '')}
    session = Mock()
    session.get.return_value = response
    finding = {
        'type': case['verifier'],
        'confidence': 'probable',
        'verification_target': case['verification_target'],
    }
    result = VERIFIERS[case['verifier']](finding, session=session)
    assert result is finding
    assert result['confidence'] == case['expected_confidence']
    assert result['verification_note']
    session.get.assert_called_once()
