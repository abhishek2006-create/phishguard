import logging

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy.exc import SQLAlchemyError

from app.api import check,domain_rules, health, history, reports
from app.config import APP_NAME, APP_VERSION

logger = logging.getLogger(__name__)

app = FastAPI(
    title=APP_NAME,
    description="PhishGuard phishing URL analysis service",
    version=APP_VERSION,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ],
    # Chrome extension IDs contain 32 characters from a-p.
    allow_origin_regex=r"^chrome-extension://[a-p]{32}$",
    allow_credentials=False,
    allow_methods=["GET", "POST","PATCH","DELETE"],
    allow_headers=["Content-Type"],
)


@app.exception_handler(SQLAlchemyError)
async def handle_database_error(request, exc: SQLAlchemyError):
    logger.exception("Database operation failed for %s %s", request.method, request.url.path)
    return JSONResponse(
        status_code=503,
        content={"detail": "Database operation failed."},
    )

app.include_router(
    domain_rules.router,
    prefix="/api",
    tags=["Domain Rules"],
)
app.include_router(health.router, prefix="/api", tags=["Health"])
app.include_router(check.router, prefix="/api", tags=["URL Analysis"])
app.include_router(history.router, prefix="/api", tags=["History"])
app.include_router(reports.router, prefix="/api", tags=["Reports"])

@app.get("/")
def root():
    return {
        "message": "Welcome to PhishGuard API",
        "docs": "/docs",
        "health": "/api/health",
    }
