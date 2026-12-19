package com.akbo.auth.api.jose;

/** Signals a missing or unusable JWT signing key configuration, which must stop startup. */
public class InvalidJwtSigningKeyException extends IllegalStateException {

    public InvalidJwtSigningKeyException(final String message) {
        super(message);
    }

    public InvalidJwtSigningKeyException(final String message, final Throwable cause) {
        super(message, cause);
    }
}
