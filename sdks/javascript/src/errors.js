"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.RateLimitError = exports.DecryptionError = exports.ValidationError = exports.NotFoundError = exports.ForbiddenError = exports.AuthenticationError = exports.CredentialsError = void 0;
/** Base error for all @credentials/sdk failures. */
class CredentialsError extends Error {
    statusCode;
    code;
    constructor(message, statusCode = 0, code = 'CREDENTIALS_ERROR') {
        super(message);
        this.name = this.constructor.name;
        this.statusCode = statusCode;
        this.code = code;
    }
}
exports.CredentialsError = CredentialsError;
/** 401 — Missing, invalid, revoked, or expired token, or missing local decryption key. */
class AuthenticationError extends CredentialsError {
    constructor(message, statusCode = 401) {
        super(message, statusCode, 'AUTHENTICATION_ERROR');
    }
}
exports.AuthenticationError = AuthenticationError;
/** 403 — Missing scope or plan-locked read-only item or server-mode org item restriction. */
class ForbiddenError extends CredentialsError {
    constructor(message, statusCode = 403) {
        super(message, statusCode, 'FORBIDDEN');
    }
}
exports.ForbiddenError = ForbiddenError;
/** 404 — Item does not exist or is unreachable by this token (e.g., ownItemsOnly). */
class NotFoundError extends CredentialsError {
    constructor(message, statusCode = 404) {
        super(message, statusCode, 'NOT_FOUND');
    }
}
exports.NotFoundError = NotFoundError;
/** 400 — Invalid request payload or parameters. */
class ValidationError extends CredentialsError {
    constructor(message, statusCode = 400) {
        super(message, statusCode, 'VALIDATION_ERROR');
    }
}
exports.ValidationError = ValidationError;
/** 422 or local AEAD/RSA unwrap error — item or key blob could not be decrypted. */
class DecryptionError extends CredentialsError {
    constructor(message, statusCode = 422) {
        super(message, statusCode, 'DECRYPTION_ERROR');
    }
}
exports.DecryptionError = DecryptionError;
/** 429 — Rate limit exceeded (120 requests per 15 minutes per token/IP). */
class RateLimitError extends CredentialsError {
    retryAfterSeconds;
    constructor(message, retryAfterSeconds) {
        super(message, 429, 'RATE_LIMIT');
        this.retryAfterSeconds = retryAfterSeconds;
    }
}
exports.RateLimitError = RateLimitError;
//# sourceMappingURL=errors.js.map