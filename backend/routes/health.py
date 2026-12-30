"""Liveness and readiness."""

from fastapi import APIRouter, Request

router = APIRouter(prefix="/health", tags=["Health"])


@router.get("/")
async def health_check(request: Request):
    """Readiness, not just liveness.

    Reports whether the model actually loaded, so a container that came up
    without `model.pkl` is visibly degraded instead of quietly answering every
    scan with a 0.0 confidence score.
    """
    state = request.app.state
    model_ready = getattr(state, "model", None) is not None
    return {
        "status": "healthy" if model_ready else "degraded",
        "model_loaded": model_ready,
        "features": len(getattr(state, "feature_order", [])),
        "enrichment": list(state.enabled_enrichment),
        "version": "2.0.0",
    }
