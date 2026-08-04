"""Public SDK exceptions."""


class SberError(RuntimeError):
    """Base exception for the async SDK."""


class MissingSession(SberError):
    """The imported session is absent, expired, or incomplete."""


class InsecureSessionFile(SberError):
    """A secret-bearing file has unsafe filesystem permissions."""


class AuthenticationExpired(SberError):
    """Sber rejected the current authenticated browser session."""


class ApiError(SberError):
    """The remote API returned an unexpected response."""


class ApiRejected(ApiError):
    """The API returned a valid ``success=false`` business rejection."""

    def __init__(
        self,
        message: str,
        *,
        code: str | None = None,
        title: str | None = None,
        text: str | None = None,
        uuid: str | None = None,
        system: str | None = None,
    ):
        super().__init__(message)
        self.code = code
        self.title = title
        self.text = text
        self.uuid = uuid
        self.system = system


class TransportError(SberError):
    """The HTTP transport failed without receiving a usable response."""


class MutationUncertain(SberError):
    """A write request was sent, but its final server-side result is unknown."""


class PinAuthError(SberError):
    """Remembered-browser PIN authentication failed without exposing secrets."""

    def __init__(
        self,
        message: str,
        *,
        code: str | None = None,
        status_code: int | None = None,
        remaining_attempts: int | None = None,
        reset_cookies: bool = False,
    ):
        super().__init__(message)
        self.code = code
        self.status_code = status_code
        self.remaining_attempts = remaining_attempts
        self.reset_cookies = reset_cookies


class PinCaptchaRequired(PinAuthError):
    """The server requires an image or audio captcha before another PIN attempt."""

    def __init__(
        self,
        message: str,
        *,
        code: str,
        status_code: int | None,
        image_url: str | None,
        audio_url: str | None,
    ):
        super().__init__(message, code=code, status_code=status_code)
        self.image_url = image_url
        self.audio_url = audio_url


class PinOtpRequired(PinAuthError):
    """PIN proof succeeded, but the server requires an SMS one-time password."""

    def __init__(self, *, lifetime: int | None, remaining_attempts: int | None):
        super().__init__(
            "Сбер запросил SMS-код",
            code="otp_required",
            remaining_attempts=remaining_attempts,
        )
        self.lifetime = lifetime
