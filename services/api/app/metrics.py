from time import perf_counter

from fastapi import FastAPI, Request, Response
from prometheus_client import (
    CollectorRegistry,
    Counter,
    Histogram,
    CONTENT_TYPE_LATEST,
    generate_latest,
)


def install_metrics(app: FastAPI) -> None:
    registry = CollectorRegistry()

    requests = Counter(
        "secops_http_requests_total",
        "Total SecOps API requests",
        ["method", "route", "status"],
        registry=registry,
    )

    duration = Histogram(
        "secops_http_request_duration_seconds",
        "SecOps API request latency in seconds",
        ["route"],
        buckets=(
            0.005, 0.01, 0.025, 0.05, 0.1,
            0.25, 0.5, 1, 2, 5, 10, 30, 60, 120
        ),
        registry=registry,
    )

    @app.middleware("http")
    async def collect_metrics(request: Request, call_next):
        if request.url.path in {"/metrics", "/health", "/ready"}:
            return await call_next(request)

        started = perf_counter()
        status_code = 500

        try:
            response = await call_next(request)
            status_code = response.status_code
            return response
        finally:
            route = getattr(
                request.scope.get("route"), "path", "unmatched"
            )
            method = request.method

            if method not in {
                "GET", "POST", "PUT", "PATCH",
                "DELETE", "OPTIONS", "HEAD"
            }:
                method = "OTHER"

            requests.labels(
                method=method,
                route=route,
                status=f"{status_code // 100}xx",
            ).inc()

            duration.labels(route=route).observe(
                perf_counter() - started
            )

    @app.get("/metrics", include_in_schema=False)
    def expose_metrics():
        return Response(
            content=generate_latest(registry),
            headers={"Content-Type": CONTENT_TYPE_LATEST},
        )