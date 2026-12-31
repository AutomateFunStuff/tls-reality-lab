from fastapi import APIRouter

from app.core.config import settings

from app.models.system import (
    HealthResponse,
    PrivacyResponse,
)


router = APIRouter(
    prefix="/api/v1",
    tags=["System"],
)


@router.get(
    "/health",
    response_model=HealthResponse,
)
def health_check() -> HealthResponse:

    return HealthResponse(

        service=settings.app_name,

        version=settings.api_version,

    )


@router.get(
    "/privacy",
    response_model=PrivacyResponse,
)
def privacy_policy() -> PrivacyResponse:

    return PrivacyResponse()
