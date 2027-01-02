"""Tests for the report download endpoint's pending/terminal states.

Run with:
    cd backend && python3 -m pytest tests/test_report_download.py -v
"""
import asyncio
import os
import sys
import uuid
from unittest.mock import MagicMock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest
from fastapi import HTTPException
from fastapi.responses import StreamingResponse

import routers.report as report_router
from config import settings
from models import ScanStatus


def _scan(status=ScanStatus.complete):
    scan = MagicMock()
    scan.id = uuid.uuid4()
    scan.domain = "demo-target.example"
    scan.status = status
    scan.user_id = None
    scan.completed_at = None
    scan.started_at = None
    return scan


def _report(pdf_data=b"%PDF-1.4 fake"):
    report = MagicMock()
    report.pdf_data = pdf_data
    return report


def _db(scan, report):
    db = MagicMock()
    scan_query = MagicMock()
    scan_query.filter.return_value.first.return_value = scan
    report_query = MagicMock()
    report_query.filter.return_value.first.return_value = report
    db.query.side_effect = [scan_query, report_query]
    return db


class TestReportDownload:
    def test_existing_pdf_downloads_successfully(self):
        import sys
        import types

        fake_generator = types.ModuleType("reports.generator")
        fake_generator.safe_filename = lambda domain, date: "vapt_report_demo-target.example_20260626.pdf"
        sys.modules["reports.generator"] = fake_generator

        scan = _scan(ScanStatus.complete)
        report = _report(b"%PDF-existing")
        db = _db(scan, report)

        response = report_router.download_report(scan.id, MagicMock(), db)

        assert isinstance(response, StreamingResponse)
        assert response.media_type == "application/pdf"
        assert "attachment" in response.headers["content-disposition"]
        assert "vapt_report_" in response.headers["content-disposition"]

        async def collect():
            chunks = []
            async for chunk in response.body_iterator:
                chunks.append(chunk)
            return b"".join(chunks)

        assert asyncio.run(collect()) == b"%PDF-existing"

    @pytest.mark.parametrize("status", [
        ScanStatus.queued,
        ScanStatus.running,
        ScanStatus.analysing,
        ScanStatus.awaiting_user_decision,
    ])
    def test_pending_scan_without_pdf_returns_pending(self, status):
        scan = _scan(status)
        db = _db(scan, None)

        with pytest.raises(HTTPException) as exc:
            report_router.download_report(scan.id, MagicMock(), db)

        assert exc.value.status_code == 202
        assert isinstance(exc.value.detail, dict)
        assert exc.value.detail["status"] == "pending"

    def test_completed_scan_without_pdf_returns_pending(self):
        scan = _scan(ScanStatus.complete)
        db = _db(scan, None)

        with pytest.raises(HTTPException) as exc:
            report_router.download_report(scan.id, MagicMock(), db)

        assert exc.value.status_code == 202
        assert isinstance(exc.value.detail, dict)
        assert exc.value.detail["status"] == "pending"
        assert exc.value.detail["message"] == "Report generating"

    def test_failed_scan_without_pdf_returns_terminal_error(self):
        scan = _scan(ScanStatus.failed)
        db = _db(scan, None)

        with pytest.raises(HTTPException) as exc:
            report_router.download_report(scan.id, MagicMock(), db)

        assert exc.value.status_code == 409
        assert "fail" in str(exc.value.detail).lower()

    def test_cancelled_scan_without_pdf_returns_terminal_error(self):
        scan = _scan(ScanStatus.cancelled)
        db = _db(scan, None)

        with pytest.raises(HTTPException) as exc:
            report_router.download_report(scan.id, MagicMock(), db)

        assert exc.value.status_code == 409
        assert "cancel" in str(exc.value.detail).lower()

    def test_ownership_protection_remains_enforced(self, monkeypatch):
        from unittest.mock import MagicMock as MM

        monkeypatch.setattr(settings, "REQUIRE_AUTH", True)
        user_b = MM()
        user_b.id = uuid.uuid4()
        monkeypatch.setattr("security.get_current_user", lambda req, db: user_b)

        scan = _scan(ScanStatus.complete)
        scan.user_id = uuid.uuid4()  # owned by another user
        db = MM()
        query = MM()
        query.filter.return_value.first.return_value = scan
        db.query.return_value = query

        with pytest.raises(HTTPException) as exc:
            report_router.download_report(scan.id, MM(), db)

        assert exc.value.status_code == 404

    def test_report_endpoint_other_user_returns_404(self, monkeypatch):
        from unittest.mock import MagicMock as MM

        monkeypatch.setattr(settings, "REQUIRE_AUTH", True)
        user_b = MM()
        user_b.id = __import__("uuid").uuid4()
        monkeypatch.setattr("security.get_current_user", lambda req, db: user_b)

        scan = _scan(ScanStatus.complete)
        scan.user_id = __import__("uuid").uuid4()  # owned by another user
        db = MM()
        query = MM()
        query.filter.return_value.first.return_value = scan
        db.query.return_value = query

        with pytest.raises(HTTPException) as exc:
            report_router.download_report(scan.id, MM(), db)

        assert exc.value.status_code == 404
