"""FastAPI application entrypoint for RetestKit."""

from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, Response
from fastapi.staticfiles import StaticFiles

from retestkit.api.routes import router
from retestkit.config import FRONTEND_DIR, settings
from retestkit.database.init_db import init_db
from retestkit.engine.homelab import homelab_manager
from retestkit.engine.scheduler import scheduler_manager


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    scheduler_manager.start(poll_seconds=30.0)
    yield
    scheduler_manager.stop()
    homelab_manager.stop()


app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION,
    description="Continuous Vulnerability Remediation Verification Platform",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def security_headers_middleware(request: Request, call_next) -> Response:
    resp = await call_next(request)
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "SAMEORIGIN"
    resp.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    return resp


app.include_router(router)

assets_dir = FRONTEND_DIR / "assets"
if assets_dir.exists():
    app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")


@app.get("/", include_in_schema=False)
def serve_spa():
    return FileResponse(str(FRONTEND_DIR / "index.html"))
