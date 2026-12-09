package credentials

import (
	"errors"
	"fmt"
	"net/http"
)

// APIError represents an error returned by the Credentials /api/v1 endpoint or client.
type APIError struct {
	StatusCode int
	Code       string
	Message    string
	RetryAfter int
}

func (e *APIError) Error() string {
	if e.StatusCode > 0 {
		return fmt.Sprintf("credentials: %s (HTTP %d, %s)", e.Message, e.StatusCode, e.Code)
	}
	return fmt.Sprintf("credentials: %s (%s)", e.Message, e.Code)
}

var (
	ErrAuthentication = errors.New("credentials: authentication failed")
	ErrForbidden      = errors.New("credentials: forbidden")
	ErrNotFound       = errors.New("credentials: not found")
	ErrValidation     = errors.New("credentials: validation error")
	ErrDecryption     = errors.New("credentials: decryption failed")
	ErrRateLimit      = errors.New("credentials: rate limit exceeded")
)

func (e *APIError) Unwrap() error {
	switch e.StatusCode {
	case http.StatusUnauthorized:
		return ErrAuthentication
	case http.StatusForbidden:
		return ErrForbidden
	case http.StatusNotFound:
		return ErrNotFound
	case http.StatusBadRequest:
		return ErrValidation
	case http.StatusUnprocessableEntity:
		return ErrDecryption
	case http.StatusTooManyRequests:
		return ErrRateLimit
	default:
		if e.Code == "DECRYPTION_ERROR" {
			return ErrDecryption
		}
		if e.Code == "AUTHENTICATION_ERROR" {
			return ErrAuthentication
		}
		if e.Code == "VALIDATION_ERROR" {
			return ErrValidation
		}
		return nil
	}
}
