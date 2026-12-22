package com.akbo.auth.exception;

import org.springframework.http.HttpStatus;
import org.springframework.web.client.HttpStatusCodeException;

public class TooManyRequestsException extends HttpStatusCodeException {

    public TooManyRequestsException(final String message) {
        super(HttpStatus.TOO_MANY_REQUESTS, message);
    }
}
