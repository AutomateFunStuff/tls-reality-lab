import os

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Settings:

    app_name: str = "TLS Reality Lab API"

    api_version: str = "0.1.0"

    environment: str = "development"

    openssl_binary: str = (
        "/opt/homebrew/opt/openssl@3/bin/openssl"
    )

    allowed_origins: tuple[str, ...] = (
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    )

    allowed_tls_port: int = 443

    probe_timeout_seconds: int = 10

    scan_timeout_seconds: int = 60

    max_url_length: int = 2048


def get_settings() -> Settings:

    return Settings(

        openssl_binary=os.environ.get(

            "TLS_LAB_OPENSSL_BINARY",

            "/opt/homebrew/opt/openssl@3/bin/openssl",

        ),

    )


settings = get_settings()
