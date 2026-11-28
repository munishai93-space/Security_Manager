import logging
import os
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles

from app.api.audit import router as audit_router
from app.api.auth import router as auth_router
from app.api.deps import _factory
from app.api.devices import router as devices_router
from app.api.secrets import router as secrets_router
from app.api.vms import router as vms_router
from app.audit.service import AuditError, record_event
from app.core.clientip import client_ip, parse_forwarded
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
app.include_router(audit_router)

# Static UI (no build step, no inline scripts). The device gate covers it like everything else.
app.mount("/ui", StaticFiles(directory=Path(__file__).resolve().parents[2] / "frontend", html=True),
          name="ui")

@app.exception_handler(RequestValidationError)
async def _validation_error(request: Request, exc: RequestValidationError):
    # Never echo submitted values back (they could be credentials): field names + messages only.
    return JSONResponse({"detail": [{"loc": [str(x) for x in e["loc"]], "msg": e["msg"]}
                                    for e in exc.errors()]}, status_code=422)


_UNSAFE = {"POST", "PUT", "PATCH", "DELETE"}
_DENIED = {"detail": "ACCESS DENIED"}


def _denied_response() -> JSONResponse:
    """Generic 403. Only the local trial helper (TRIAL_HINT=1) adds a hint for humans."""
    body = dict(_DENIED)
    if os.environ.get("TRIAL_HINT") == "1":
        body["hint"] = ("TRIAL: this is the raw app address. Open http://127.0.0.1:8080/ instead "
                        "(it adds the trusted-device headers). If you are on 8080, see the "
                        "'serve' window for a 'device check failed' line.")
    return JSONResponse(body, status_code=403)
# Static, data-free files a brand-new (unregistered) device may load to enroll itself.
_ENROLL_STATIC = {"/ui/enroll.html", "/ui/enroll.js", "/ui/styles.css"}
_API_CSP = "default-src 'none'; frame-ancestors 'none'"
_UI_CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
           "img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")


def _deny(request: Request, reason: str) -> JSONResponse:
    """Generic 403; the reason goes to the audit log only (never to the client)."""
    ip = client_ip(request)
    try:
        with _factory()() as db:
            record_event(db, action="device_access", result="denied",
                         resource_type=reason, source_ip=ip)
            db.commit()
    except Exception:  # audit unavailable: still fail closed, log without details
        logging.getLogger(__name__).error("audit write failed during device denial")
    return _denied_response()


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
    # The proxy is authenticated now, so the address it forwards can be trusted.
    request.state.client_ip = parse_forwarded(request.headers.get("x-forwarded-for"))
    fp = device_service.normalize_fingerprint(request.headers.get("x-client-cert-fingerprint"))
    if fp is None:
        return _deny(request, "no_client_cert")
    request.state.fingerprint = fp
    try:
        with _factory()() as db:
            existing = device_service.get_by_fingerprint(db, fp)
            is_enroll = request.method == "POST" and request.url.path == "/devices/enroll"
            if existing is None and request.method == "GET" and \
                    request.url.path in _ENROLL_STATIC:
                return None  # enrollment page for a new device (static, no data)
            if is_enroll:
                if existing is None:
                    return None  # new device: CA-signed cert plus a one-time code
                return _deny(request, "already_registered")  # enrolment is for new devices only
            device = device_service.authenticate_device(db, fp)
            if device is None:
                return _deny(request, "unregistered_or_revoked")
            db.commit()
            request.state.device_id = device.id
    except Exception as exc:
        # Fail closed. The real reason goes to the server log only (never to the client).
        logging.getLogger(__name__).error(
            "device check failed (%s). Is the database running and set up? Trial users: run "
            "'python scripts/dev_trial.py setup'.", type(exc).__name__)
        return _denied_response()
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
    response.headers["Content-Security-Policy"] = (
        _UI_CSP if request.url.path.startswith("/ui") else _API_CSP)
    response.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"
    return response


@app.get("/", include_in_schema=False)
def root() -> RedirectResponse:
    return RedirectResponse("/ui/")


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}
