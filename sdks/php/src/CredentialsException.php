<?php

declare(strict_types=1);

namespace CredentialsOne\Sdk;

use RuntimeException;

class CredentialsException extends RuntimeException
{
    public function __construct(
        string $message,
        public readonly int $statusCode = 0,
        public readonly string $errorCode = 'CREDENTIALS_ERROR'
    ) {
        parent::__construct($message, $statusCode);
    }
}
