from fastapi import APIRouter, Request, Response

from backend.app.schemas.common import Envelope, Meta
from backend.app.services.showcase import DemoAnalysis, DemoCatalog, DemoQuestion, analyze, catalog

router = APIRouter(prefix="/api/v1/demo", tags=["synthetic showcase"])


@router.get("/catalog", response_model=Envelope[DemoCatalog])
def demo_catalog(request: Request, response: Response) -> Envelope[DemoCatalog]:
    response.headers["Cache-Control"] = "no-store"
    return Envelope(data=catalog(), meta=Meta(request_id=request.state.request_id))


@router.post("/analyze", response_model=Envelope[DemoAnalysis])
def demo_analyze(
    body: DemoQuestion, request: Request, response: Response
) -> Envelope[DemoAnalysis]:
    response.headers["Cache-Control"] = "no-store"
    return Envelope(data=analyze(body), meta=Meta(request_id=request.state.request_id))
