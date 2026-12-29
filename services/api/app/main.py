import psycopg

from fastapi import FastAPI, HTTPException

from app.db import connect_db
from app.intake import router as intake_router

from .ops_routes import router as ops_router

from .investigation_routes import router as investigation_router

from .recovery_routes import router as recovery_router

from .agent_routes import router as agent_router

from .telemetry_routes import router as telemetry_router

from .metrics import install_metrics


app = FastAPI(
    title="SecOps AI API",
    description="Defensive Security Operations Automation",
    version="0.1.0",
)

app.include_router(intake_router)

install_metrics(app)


@app.get("/health")
def health():
    return {
        "status": "healthy",
        "service": "secops-ai-api",
    }


@app.get("/ready")
def readiness():
    try:
        with connect_db() as conn:
            result = conn.execute(
                """
                SELECT version
                FROM secops.schema_migrations
                WHERE version = %s
                """,
                (1,),
            ).fetchone()

    except (psycopg.Error, KeyError, ValueError):
        raise HTTPException(
            status_code=503,
            detail="Database unavailable",
        ) from None

    if result is None:
        raise HTTPException(
            status_code=503,
            detail="Database schema not ready",
        )

    return {
        "status": "ready",
        "database": "connected",
        "schema_version": result[0],
    }

app.include_router(investigation_router)

app.include_router(ops_router)

app.include_router(recovery_router)

app.include_router(agent_router)

app.include_router(telemetry_router)