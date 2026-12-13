"""MAMZO FastAPI application entry point."""
import os

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api import analysis, files, health, history, intel

app = FastAPI(
    title="MAMZO API",
    description="Multi-Artifact Malware Zone Observer",
    version="0.1.0",
)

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
            if not token:
                return await call_next(request)
            given = request.query_params.get("t") or request.headers.get("x-mamzo-token") or request.cookies.get("mamzo") or ""
            ok = secrets.compare_digest(given.encode(), token.encode())
            if request.url.path.startswith("/api") and not ok:
                return JSONResponse({"detail": "Missing or wrong session token"}, status_code=401)
            response = await call_next(request)
            if ok and request.query_params.get("t"):
                response.set_cookie("mamzo", token, httponly=True, samesite="strict", path="/")
            return response

    app.add_middleware(SessionToken)

app.include_router(health.router, prefix="/api", tags=["system"])
app.include_router(files.router, prefix="/api", tags=["files"])
app.include_router(analysis.router, prefix="/api", tags=["analysis"])
app.include_router(history.router, prefix="/api", tags=["history"])
app.include_router(intel.router, prefix="/api", tags=["online"])
