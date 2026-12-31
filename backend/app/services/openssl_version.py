import re

from dataclasses import dataclass
from datetime import datetime

from app.services.openssl_executor import (
    OpenSSLOperation,
    execute_openssl,
)


class OpenSSLVersionError(ValueError):
    """Raised when version metadata cannot be parsed."""


VERSION_PATTERN = (
    r"(?P<version>"
    r"(?P<major>[0-9]+)\."
    r"(?P<minor>[0-9]+)\."
    r"(?P<patch>[0-9]+)"
    r")"
)


VERSION_LINE = re.compile(

    r"^OpenSSL "
    + VERSION_PATTERN
    + r"(?P<suffix>[a-z]+|[-+][A-Za-z0-9.+-]+)?"
    + r" +(?P<date>[0-9]{1,2} [A-Za-z]{3} [0-9]{4})$"

)


@dataclass(frozen=True, slots=True)
class OpenSSLVersionInfo:

    product: str

    version: str

    major: int

    minor: int

    patch: int

    release_date: str

    suffix: str | None

    library_version: str | None

    library_version_matches: bool | None

    @property
    def is_prerelease(self) -> bool:

        if self.suffix is None:

            return False

        return self.suffix.startswith("-")

    @property
    def version_tuple(self) -> tuple[int, int, int]:

        return (
            self.major,
            self.minor,
            self.patch,
        )


def parse_version_line(value: str):

    match = VERSION_LINE.fullmatch(
        value.strip()
    )

    if match is None:

        raise OpenSSLVersionError(
            "Unsupported OpenSSL version format."
        )

    try:

        release_date = datetime.strptime(

            match.group("date"),

            "%d %b %Y",

        ).date().isoformat()

    except ValueError:

        raise OpenSSLVersionError(
            "Invalid OpenSSL release date."
        ) from None

    version = (
        match.group("version")
        + (match.group("suffix") or "")
    )

    return match, version, release_date


def parse_openssl_version(
    output: str,
) -> OpenSSLVersionInfo:

    if not isinstance(output, str):

        raise OpenSSLVersionError(
            "Invalid version output."
        )

    output = output.strip()

    if not output or len(output) > 512:

        raise OpenSSLVersionError(
            "Invalid version output length."
        )

    if "\n" in output or "\r" in output:

        raise OpenSSLVersionError(
            "Unexpected multiline version output."
        )

    executable_output = output

    library_version = None

    library_matches = None

    if " (Library: " in output:

        executable_output, library_output = (
            output.split(" (Library: ", 1)
        )

        if not library_output.endswith(")"):

            raise OpenSSLVersionError(
                "Invalid library version format."
            )

        _, library_version, _ = parse_version_line(
            library_output[:-1]
        )

    match, version, release_date = (
        parse_version_line(executable_output)
    )

    if library_version is not None:

        library_matches = (
            version == library_version
        )

    return OpenSSLVersionInfo(

        product="OpenSSL",

        version=version,

        major=int(match.group("major")),

        minor=int(match.group("minor")),

        patch=int(match.group("patch")),

        release_date=release_date,

        suffix=match.group("suffix"),

        library_version=library_version,

        library_version_matches=library_matches,

    )


def detect_openssl_version(
    *,
    binary: str | None = None,
) -> OpenSSLVersionInfo:

    result = execute_openssl(

        OpenSSLOperation.VERSION,

        binary=binary,

    )

    return parse_openssl_version(
        result.output
    )
