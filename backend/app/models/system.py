from typing import Literal

from pydantic import BaseModel, ConfigDict


class HealthResponse(BaseModel):

    model_config = ConfigDict(extra="forbid")

    status: Literal["ok"] = "ok"

    service: str

    version: str


class PrivacyResponse(BaseModel):

    model_config = ConfigDict(extra="forbid")

    live_scanning_enabled: bool = False

    persistent_scan_storage: bool = False

    session_secret_collection: bool = False

    private_key_collection: bool = False

    packet_capture_enabled: bool = False

    third_party_analytics: bool = False

    scope: str = (
        "Public HTTPS endpoint metadata only"
    )
