package com.akbo.auth.api.cli;

/** User-facing validation or data error for local-user commands. */
public class LocalUserCliException extends RuntimeException {

    public LocalUserCliException(final String message) {
        super(message);
    }
}
