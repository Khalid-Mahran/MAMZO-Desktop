"""MAMZO FastAPI application entry point."""
import os
import sys
import time

from fastapi import FastAPI
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.exc import OperationalError

from app.version import VERSION

from app.api import aiconnect, analysis, evidence, files, health, history, inspectfile, intel, link, modelinfo

_desktop = bool(os.environ.get("MAMZO_SETTINGS"))
BODY_LIMITS = (("/api/inspect", 201), ("/api/inspect/extract", 201), ("/evidence", 501), ("/compare-original", 201), ("/yara/scan", 5))  # MB, path ends


class BodyLimit:
    """Refuse a body that is too large before it is written to the temporary folder."""

    def __init__(self, inner):
        self.inner = inner

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http" and scope["method"] in ("POST", "PUT", "PATCH"):
            size = next((int(v) for k, v in scope["headers"] if k == b"content-length" and v.isdigit()), None)
            limit = next((mb for end, mb in BODY_LIMITS if scope["path"].endswith(end)), None if scope["path"].endswith("/files/upload") else 2)
            if limit and (size is None or size > limit * 1024 * 1024) and scope["path"].startswith("/api"):
                from starlette.responses import JSONResponse

                bad = JSONResponse({"detail": f"File is larger than {limit - 1} MB" if size else "The size of the request is missing"}, status_code=413 if size else 411)
                if size is None and not any(k == b"transfer-encoding" for k, _ in scope["headers"]):
                    return await self.inner(scope, receive, send)  # no body at all
                return await bad(scope, receive, send)
        return await self.inner(scope, receive, send)


def other_user(client) -> bool:
    """Linux tells which user owns a local connection. Another user of the same computer is refused even with the token."""
    if not sys.platform.startswith("linux") or not client or client[0] != "127.0.0.1":
        return False
    try:
        with open("/proc/net/tcp") as f:
            for line in f:
                p = line.split()
                if len(p) > 7 and p[1] == f"0100007F:{client[1]:04X}":
                    return int(p[7]) not in (os.getuid(), 0)
    except (OSError, ValueError):
        pass
    return False


app = FastAPI(
    docs_url=None if _desktop else "/docs", redoc_url=None if _desktop else "/redoc", openapi_url=None if _desktop else "/openapi.json",
    title="MAMZO API",
    description="Multi-Artifact Malware Zone Observer",
    version=VERSION,
)

app.add_middleware(BodyLimit)

if not os.environ.get("MAMZO_SETTINGS"):  # development server only; the desktop app serves its own page, so no cross-origin access
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
        allow_headers=["*"],
    )

if os.environ.get("MAMZO_SETTINGS"):  # desktop app: only answer requests addressed to this computer (blocks DNS rebinding)
    from starlette.middleware.trustedhost import TrustedHostMiddleware

    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost", "[::1]", "testserver"])

if os.environ.get("MAMZO_SETTINGS"):  # desktop app: the API also needs the secret this run's window was started with
    import secrets

    from starlette.middleware.base import BaseHTTPMiddleware
    from starlette.responses import JSONResponse

    class SessionToken(BaseHTTPMiddleware):
        """Other programs on this computer (or other users of a shared one) know the port but not the token.
        The window opens /?t=<ticket>; the token is then kept in an HttpOnly, SameSite=Strict cookie. The ticket works for half a
        minute only, because the start address of a browser can be read in the list of running programs."""

        first_use = None

        def _opens(self, given: str, token: str) -> bool:
            ticket = os.environ.get("MAMZO_TICKET")
            if not ticket:
                return secrets.compare_digest(given.encode(), token.encode())
            if not secrets.compare_digest(given.encode(), ticket.encode()):
                return False
            SessionToken.first_use = SessionToken.first_use or time.monotonic()
            return time.monotonic() - SessionToken.first_use < 30

        async def dispatch(self, request, call_next):
            token = os.environ.get("MAMZO_TOKEN")
            is_api = request.url.path.startswith("/api")
            if not token:
                if is_api and os.environ.get("MAMZO_REQUIRE_TOKEN"):  # fail closed when the launcher forgot to set one
                    return JSONResponse({"detail": "No session token is configured"}, status_code=503)
                return await call_next(request)
            # The URL token only opens the page (then it becomes the cookie); the API takes the header or the cookie.
            given = request.headers.get("x-mamzo-token") or request.cookies.get("mamzo") or ""
            ok = secrets.compare_digest(given.encode(), token.encode()) or (not is_api and self._opens(request.query_params.get("t") or "", token))
            if other_user(request.client):
                return JSONResponse({"detail": "This MAMZO belongs to another user of the computer"}, status_code=403)
            if is_api and request.headers.get("sec-fetch-site") in ("same-site", "cross-site"):
                # another page on this computer (a different port counts as same-site) is not our window
                return JSONResponse({"detail": "Cross-origin request refused"}, status_code=403)
            if is_api and not ok:
                return JSONResponse({"detail": "Missing or wrong session token"}, status_code=401)
            response = await call_next(request)
            response.headers["X-Frame-Options"] = "DENY"
            response.headers["Content-Security-Policy"] = "frame-ancestors 'none'"
            if ok and request.query_params.get("t"):
                response.set_cookie("mamzo", token, httponly=True, samesite="strict", path="/")
            return response

    app.add_middleware(SessionToken)


@app.exception_handler(RequestValidationError)
async def bad_request(request, exc):
    """The usual answer without the input: it can hold a key, or values that JSON cannot carry."""
    from starlette.responses import JSONResponse

    return JSONResponse({"detail": [{"loc": [str(x) for x in e.get("loc", ())], "msg": str(e.get("msg", "")), "type": str(e.get("type", ""))} for e in exc.errors()]}, status_code=422)


@app.exception_handler(OSError)
@app.exception_handler(OperationalError)
async def storage_problem(request, exc):
    import logging

    from starlette.responses import JSONResponse

    logging.getLogger("mamzo").error("storage problem: %s", type(exc).__name__, exc_info=exc)
    return JSONResponse({"detail": "MAMZO could not read or write its data folder. Check that the disk is not full and that the folder can be written."}, status_code=507)


app.include_router(health.router, prefix="/api", tags=["system"])
app.include_router(files.router, prefix="/api", tags=["files"])
app.include_router(inspectfile.router, prefix="/api", tags=["inspect"])
app.include_router(analysis.router, prefix="/api", tags=["analysis"])
app.include_router(evidence.router, prefix="/api", tags=["evidence"])
app.include_router(link.router, prefix="/api", tags=["links"])
app.include_router(history.router, prefix="/api", tags=["history"])
app.include_router(intel.router, prefix="/api", tags=["online"])
app.include_router(aiconnect.router, prefix="/api", tags=["ai"])
app.include_router(modelinfo.router, prefix="/api", tags=["model"])
