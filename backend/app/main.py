"""
QR Security Scanner - FastAPI Application

Main entry point that configures the FastAPI app, includes API routers,
and sets up CORS middleware for frontend communication.
"""

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.scan import router as scan_router
from app.api.report import router as report_router

app = FastAPI(
    title="QR Security Scanner API",
    description="Scans QR codes, analyses hidden content, detects malicious behavior, and generates security ratings.",
    version="1.0.0",
)

# CORS: allow frontend dev server and common origins
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:3000",
        "http://localhost:3001",
        "http://127.0.0.1:3000",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(scan_router)
app.include_router(report_router)


@app.get("/", tags=["health"])
async def root():
    """Health check endpoint."""
    return {"status": "ok", "service": "QR Security Scanner API", "version": "1.0.0"}


@app.get("/health", tags=["health"])
async def health():
    """Detailed health check."""
    from app.api.ml_model import load_model
    model = load_model()
    return {
        "status": "ok",
        "ml_model_loaded": model is not None,
    }
