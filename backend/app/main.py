"""MAMZO FastAPI application entry point."""
import os

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api import aiconnect, analysis, evidence, files, health, history, inspectfile, intel, modelinfo

_desktop = bool(os.environ.get("MAMZO_SETTINGS"))
app = FastAPI(
    docs_url=None if _desktop else "/docs", redoc_url=None if _desktop else "/redoc", openapi_url=None if _desktop else "/openapi.json",
    title="MAMZO API",
    description="Multi-Artifact Malware Zone Observer",
    version="0.2.1",
)

if not os.environ.get("MAMZO_SETTINGS"):  # development server only; the desktop app serves its own page, so no cross-origin access
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
        allow_methods=["GET", "POST", "PUT", "DELETE"],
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
        The window opens /?t=<token>; the token is then kept in an HttpOnly, SameSite=Strict cookie."""

        async def dispatch(self, request, call_next):
            token = os.environ.get("MAMZO_TOKEN")
            is_api = request.url.path.startswith("/api")
            if not token:
                if is_api and os.environ.get("MAMZO_REQUIRE_TOKEN"):  # fail closed when the launcher forgot to set one
                    return JSONResponse({"detail": "No session token is configured"}, status_code=503)
                return await call_next(request)
            # The URL token only opens the page (then it becomes the cookie); the API takes the header or the cookie.
            given = (request.headers.get("x-mamzo-token") or request.cookies.get("mamzo")
                     or ("" if is_api else request.query_params.get("t")) or "")
            ok = secrets.compare_digest(given.encode(), token.encode())
            if is_api and request.headers.get("sec-fetch-site") in ("same-site", "cross-site"):
                # another page on this computer (a different port counts as same-site) is not our window
                return JSONResponse({"detail": "Cross-origin request refused"}, status_code=403)
            if is_api and not ok:
                return JSONResponse({"detail": "Missing or wrong session token"}, status_code=401)
            response = await call_next(request)
            if ok and request.query_params.get("t"):
                response.set_cookie("mamzo", token, httponly=True, samesite="strict", path="/")
            return response

    app.add_middleware(SessionToken)

app.include_router(health.router, prefix="/api", tags=["system"])
app.include_router(files.router, prefix="/api", tags=["files"])
app.include_router(inspectfile.router, prefix="/api", tags=["inspect"])
app.include_router(analysis.router, prefix="/api", tags=["analysis"])
app.include_router(evidence.router, prefix="/api", tags=["evidence"])
app.include_router(history.router, prefix="/api", tags=["history"])
app.include_router(intel.router, prefix="/api", tags=["online"])
app.include_router(aiconnect.router, prefix="/api", tags=["ai"])
app.include_router(modelinfo.router, prefix="/api", tags=["model"])
