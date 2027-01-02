from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session

from database import get_db
from models import Report, ScanStatus
from routers.scan import get_owned_scan_or_404

router = APIRouter(prefix="/api", tags=["report"])


@router.get("/scan/{scan_id}/report")
def download_report(scan_id: UUID, http_request: Request, db: Session = Depends(get_db)):
    # Ownership enforced identically to the other scan-scoped endpoints: in
    # hosted mode a report for a scan the caller doesn't own returns 404.
    scan = get_owned_scan_or_404(scan_id, http_request, db)

    report = db.query(Report).filter(Report.scan_id == scan_id).first()

    if report is None:
        if scan.status in (
            ScanStatus.queued,
            ScanStatus.running,
            ScanStatus.analysing,
            ScanStatus.awaiting_user_decision,
        ):
            # The scan has not finished yet, so the PDF cannot exist yet.
            raise HTTPException(
                status_code=202,
                detail={"status": "pending", "message": "Scan not yet complete"},
            )
        if scan.status == ScanStatus.complete:
            # Scan finished but PDF still generating (or generation failed)
            raise HTTPException(
                status_code=202,
                detail={"status": "pending", "message": "Report generating"},
            )
        if scan.status == ScanStatus.failed:
            # A failed scan will not produce a downloadable report.
            raise HTTPException(
                status_code=409,
                detail="The scan failed and cannot continue.",
            )
        if scan.status == ScanStatus.cancelled:
            # A cancelled scan will not produce a downloadable report.
            raise HTTPException(
                status_code=409,
                detail="This scan was cancelled.",
            )
        # Unknown/non-terminal state without a report: treat as still pending.
        raise HTTPException(
            status_code=202,
            detail={"status": "pending", "message": "Scan not yet complete"},
        )

    from reports.generator import safe_filename

    date = (scan.completed_at or scan.started_at)
    filename = safe_filename(scan.domain, date)

    return StreamingResponse(
        iter([report.pdf_data]),
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
