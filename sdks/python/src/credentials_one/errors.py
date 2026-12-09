class CredentialsError(Exception):
    """Base error for all Credentials SDK errors."""

    def __init__(self, message: str, status_code: int = 0, code: str = "CREDENTIALS_ERROR") -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code


class AuthenticationError(CredentialsError):
    def __init__(self, message: str, status_code: int = 401) -> None:
        super().__init__(message, status_code, "AUTHENTICATION_ERROR")


class ForbiddenError(CredentialsError):
    def __init__(self, message: str, status_code: int = 403) -> None:
        super().__init__(message, status_code, "FORBIDDEN")


class NotFoundError(CredentialsError):
    def __init__(self, message: str, status_code: int = 404) -> None:
        super().__init__(message, status_code, "NOT_FOUND")


class ValidationError(CredentialsError):
    def __init__(self, message: str, status_code: int = 400) -> None:
        super().__init__(message, status_code, "VALIDATION_ERROR")


class DecryptionError(CredentialsError):
    def __init__(self, message: str, status_code: int = 422) -> None:
        super().__init__(message, status_code, "DECRYPTION_ERROR")


class RateLimitError(CredentialsError):
    def __init__(self, message: str, retry_after_seconds: int | None = None) -> None:
        super().__init__(message, 429, "RATE_LIMIT")
        self.retry_after_seconds = retry_after_seconds
