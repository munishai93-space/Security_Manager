import logging

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from app.api.auth import router as auth_router
from app.api.deps import _factory
from app.api.devices import router as devices_router
from app.api.secrets import router as secrets_router
from app.api.vms import router as vms_router
from app.audit.service import AuditError, record_event
from app.core.config import get_settings
from app.core.logging import configure_logging
from app.devices import service as device_service

configure_logging()

# Docs endpoints disabled: no unneeded surface.
app = FastAPI(title="Security Manager", docs_url=None, redoc_url=None, openapi_url=None)
app.include_router(auth_router)
app.include_router(devices_router)
app.include_router(vms_router)
app.include_router(secrets_router)

@app.exception_handler(RequestValidationError)
async def _validation_error(request: Request, exc: RequestValidationError):
    # Never echo submitted values back (they could be credentials): field names + messages only.
    return JSONResponse({"detail": [{"loc": [str(x) for x in e["loc"]], "msg": e["msg"]}
                                    for e in exc.errors()]}, status_code=422)


_UNSAFE = {"POST", "PUT", "PATCH", "DELETE"}
_DENIED = {"detail": "ACCESS DENIED"}


def _deny(request: Request, reason: str) -> JSONResponse:
    """Generic 403; the reason goes to the audit log only (never to the client)."""
    ip = request.client.host if request.client else "unknown"
    try:
        with _factory()() as db:
            record_event(db, action="device_access", result="denied",
                         resource_type=reason, source_ip=ip)
            db.commit()
    except Exception:  # audit unavailable: still fail closed, log without details
        logging.getLogger(__name__).error("audit write failed during device denial")
    return JSONResponse(_DENIED, status_code=403)


def _device_gate(request: Request) -> JSONResponse | None:
    """Trusted Device check. Runs before any route. Returns a response to deny."""
    request.state.device_id = None
    request.state.fingerprint = None
    if request.url.path == "/health":
        return None
    settings = get_settings()
    if not device_service.proxy_secret_ok(request.headers.get("x-proxy-auth"),
                                          settings.proxy_shared_secret):
        return _deny(request, "proxy_auth")
    fp = device_service.normalize_fingerprint(request.headers.get("x-client-cert-fingerprint"))
    if fp is None:
        return _deny(request, "no_client_cert")
    request.state.fingerprint = fp
    try:
        with _factory()() as db:
            existing = device_service.get_by_fingerprint(db, fp)
            is_enroll = request.method == "POST" and request.url.path == "/devices/enroll"
            if is_enroll:
                if existing is None:
                    return None  # new device: CA-signed cert plus a one-time code
                return _deny(request, "already_registered")  # enrolment is for new devices only
            device = device_service.authenticate_device(db, fp)
            if device is None:
                return _deny(request, "unregistered_or_revoked")
            db.commit()
            request.state.device_id = device.id
    except Exception:
        return JSONResponse(_DENIED, status_code=403)
    return None


@app.middleware("http")
async def security_middleware(request: Request, call_next):
    denied = _device_gate(request)
    if denied is not None:
        response = denied
    elif request.method in _UNSAFE and (origin := request.headers.get("origin")) \
            and origin.split("://", 1)[-1] != request.headers.get("host"):
        # CSRF defence in depth (cookies are also SameSite=Strict).
        response = JSONResponse({"detail": "Forbidden"}, status_code=403)
    else:
        response = await call_next(request)
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
    response.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"
    return response


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}
