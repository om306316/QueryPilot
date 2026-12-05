from fastapi import APIRouter, Request

from backend.app.schemas.common import Envelope, Meta, PlatformData

router = APIRouter(prefix="/api/v1", tags=["platform"])


@router.get("/platform", response_model=Envelope[PlatformData])
async def platform(request: Request) -> Envelope[PlatformData]:
    return Envelope(
        data=PlatformData(
            version=request.app.version,
            authentication_available=getattr(request.app.state, "auth", None) is not None,
            source_registration_available=getattr(request.app.state, "sources", None) is not None,
            catalog_metadata_available=getattr(request.app.state, "catalogs", None) is not None,
            intake_registration_available=getattr(request.app.state, "intake", None) is not None,
            semantic_catalog_available=getattr(request.app.state, "semantic_metrics", None)
            is not None,
            question_submission_available=getattr(request.app.state, "question_writer", None)
            is not None,
        ),
        meta=Meta(request_id=request.state.request_id),
    )
