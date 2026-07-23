from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from config import settings, validate_startup_security, ensure_secret_key, admin_blocked_posture, is_production
from routers.scan import router as scan_router
from routers.report import router as report_router
from routers.verify import router as verify_router
from routers.auth import router as auth_router

# Refuse to boot with default secrets in a production posture (no-op warning for
# local self-hosted). Runs at import so uvicorn/gunicorn can't skip it.
ensure_secret_key()
validate_startup_security()

app = FastAPI(
    title="ONUS VAPT API",
    description="ONUS - Automated Vulnerability Assessment and Penetration Testing",
    version="1.0.0",
    # L1: no interactive docs / schema disclosure in a production posture.
    **({"docs_url": None, "redoc_url": None, "openapi_url": None} if is_production() else {}),
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[o.strip() for o in settings.CORS_ORIGINS.split(",") if o.strip()],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(scan_router)
app.include_router(report_router)
app.include_router(verify_router)
app.include_router(auth_router)

# Admin analytics dashboard — LOCAL-DEV-ONLY, private. Mounted ONLY when the
# ENABLE_LOCAL_ADMIN flag is set AND we're not in a production posture. Missing
# flag => the routes never exist (404). Production sets REQUIRE_AUTH/
# SESSION_COOKIE_SECURE (is_production() -> True), so it can never mount there,
# even if the flag were set by accident. require_admin re-checks both per
# request plus loopback-only. Do not commit an .env that sets this flag.
if settings.ENABLE_LOCAL_ADMIN and not admin_blocked_posture():
    from routers.admin import router as admin_router

    app.include_router(admin_router)
