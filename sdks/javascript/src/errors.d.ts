/** Base error for all @credentials/sdk failures. */
export declare class CredentialsError extends Error {
    readonly statusCode: number;
    readonly code: string;
    constructor(message: string, statusCode?: number, code?: string);
}
/** 401 — Missing, invalid, revoked, or expired token, or missing local decryption key. */
export declare class AuthenticationError extends CredentialsError {
    constructor(message: string, statusCode?: number);
}
/** 403 — Missing scope or plan-locked read-only item or server-mode org item restriction. */
export declare class ForbiddenError extends CredentialsError {
    constructor(message: string, statusCode?: number);
}
/** 404 — Item does not exist or is unreachable by this token (e.g., ownItemsOnly). */
export declare class NotFoundError extends CredentialsError {
    constructor(message: string, statusCode?: number);
}
/** 400 — Invalid request payload or parameters. */
export declare class ValidationError extends CredentialsError {
    constructor(message: string, statusCode?: number);
}
/** 422 or local AEAD/RSA unwrap error — item or key blob could not be decrypted. */
export declare class DecryptionError extends CredentialsError {
    constructor(message: string, statusCode?: number);
}
/** 429 — Rate limit exceeded (120 requests per 15 minutes per token/IP). */
export declare class RateLimitError extends CredentialsError {
    readonly retryAfterSeconds?: number;
    constructor(message: string, retryAfterSeconds?: number);
}
