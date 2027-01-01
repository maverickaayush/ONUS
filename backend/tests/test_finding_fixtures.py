"""Offline regression cases for aggregation behavior, not field accuracy claims."""
import json
from pathlib import Path

import pytest

from analysis.aggregator import aggregate

DATA = json.loads((Path(__file__).parent / 'fixtures' / 'finding_cases.json').read_text())


@pytest.mark.parametrize('case', DATA['cases'], ids=lambda case: case['id'])
def test_aggregation_fixture(case):
    assert DATA['schema_version'] == 1
    result = aggregate([case['findings']])
    assert result['total'] == case['expected_total']
    if 'expected_sources' in case:
        assert set(result['findings'][0]['found_by']) == set(case['expected_sources'])
