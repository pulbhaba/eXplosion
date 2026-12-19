package com.akbo.auth.exception;

import org.springframework.http.HttpStatus;
import org.springframework.web.client.HttpStatusCodeException;

public class ConflictException extends HttpStatusCodeException {

    public ConflictException(final String message) {
        super(HttpStatus.CONFLICT, message);
    }
}
