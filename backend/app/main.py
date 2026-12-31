from fastapi import FastAPI, Request

from fastapi.middleware.cors import CORSMiddleware

from fastapi.responses import JSONResponse

from fastapi.exceptions import RequestValidationError

from app.api.system import router as system_router

from app.core.config import settings


def create_app() -> FastAPI:

    application = FastAPI(

        title=settings.app_name,

        version=settings.api_version,

        description=(
            "Vendor-neutral TLS and post-quantum "
            "cryptography endpoint intelligence."
        ),

        docs_url="/docs",

        redoc_url=None,

    )

    application.add_middleware(

        CORSMiddleware,

        allow_origins=list(
            settings.allowed_origins
        ),

        allow_credentials=False,

        allow_methods=["GET"],

        allow_headers=["Content-Type"],

    )

    @application.middleware("http")
    async def security_headers(
        request: Request,
        call_next,
    ):

        response = await call_next(request)

        response.headers["Cache-Control"] = (
            "no-store"
        )

        response.headers[
            "X-Content-Type-Options"
        ] = "nosniff"

        response.headers[
            "Referrer-Policy"
        ] = "no-referrer"

        response.headers[
            "X-Frame-Options"
        ] = "DENY"

        return response

    @application.exception_handler(
        RequestValidationError
    )
    async def validation_error_handler(
        request: Request,
        exc: RequestValidationError,
    ):

        return JSONResponse(

            status_code=422,

            content={
                "detail": "Invalid request."
            },

        )

    application.include_router(
        system_router
    )

    return application


app = create_app()
