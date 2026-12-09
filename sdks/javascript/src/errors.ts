/** Base error for all @credentials/sdk failures. */
export class CredentialsError extends Error {
  public readonly statusCode: number;
  public readonly code: string;

  constructor(message: string, statusCode = 0, code = 'CREDENTIALS_ERROR') {
    super(message);
    this.name = this.constructor.name;
    this.statusCode = statusCode;
    this.code = code;
  }
}

/** 401 — Missing, invalid, revoked, or expired token, or missing local decryption key. */
export class AuthenticationError extends CredentialsError {
  constructor(message: string, statusCode = 401) {
    super(message, statusCode, 'AUTHENTICATION_ERROR');
  }
}

/** 403 — Missing scope or plan-locked read-only item or server-mode org item restriction. */
export class ForbiddenError extends CredentialsError {
  constructor(message: string, statusCode = 403) {
    super(message, statusCode, 'FORBIDDEN');
  }
}

/** 404 — Item does not exist or is unreachable by this token (e.g., ownItemsOnly). */
export class NotFoundError extends CredentialsError {
  constructor(message: string, statusCode = 404) {
    super(message, statusCode, 'NOT_FOUND');
  }
}

/** 400 — Invalid request payload or parameters. */
export class ValidationError extends CredentialsError {
  constructor(message: string, statusCode = 400) {
    super(message, statusCode, 'VALIDATION_ERROR');
  }
}

/** 422 or local AEAD/RSA unwrap error — item or key blob could not be decrypted. */
export class DecryptionError extends CredentialsError {
  constructor(message: string, statusCode = 422) {
    super(message, statusCode, 'DECRYPTION_ERROR');
  }
}

/** 429 — Rate limit exceeded (120 requests per 15 minutes per token/IP). */
export class RateLimitError extends CredentialsError {
  public readonly retryAfterSeconds?: number;

  constructor(message: string, retryAfterSeconds?: number) {
    super(message, 429, 'RATE_LIMIT');
    this.retryAfterSeconds = retryAfterSeconds;
  }
}
