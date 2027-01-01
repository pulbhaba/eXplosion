package com.akbo.auth.aspect;

import com.akbo.auth.dto.ErrorDto;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.bind.annotation.ControllerAdvice;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.client.HttpStatusCodeException;
import org.springframework.web.method.annotation.MethodArgumentTypeMismatchException;

@ControllerAdvice
public class GlobalExceptionHandler {

    @ExceptionHandler(HttpStatusCodeException.class)
    public ResponseEntity<ErrorDto> handleException(HttpStatusCodeException e) {
        final ErrorDto error = new ErrorDto();
        error.setStatusCode(e.getStatusCode().value());
        error.setMessage(e.getStatusText());
        error.putItem("error", e.getMessage());
        return new ResponseEntity<>(error, e.getStatusCode());
    }

    /** A query or path parameter that cannot be read as its declared type. */
    @ExceptionHandler(MethodArgumentTypeMismatchException.class)
    public ResponseEntity<ErrorDto> handleTypeMismatch(MethodArgumentTypeMismatchException e) {
        return badRequest("Parameter '" + e.getName() + "' has an invalid value.");
    }

    /** A request body that is missing or is not the expected JSON. */
    @ExceptionHandler(HttpMessageNotReadableException.class)
    public ResponseEntity<ErrorDto> handleUnreadableBody(HttpMessageNotReadableException e) {
        return badRequest("Request body is missing or malformed.");
    }

    private static ResponseEntity<ErrorDto> badRequest(final String reason) {
        final ErrorDto error = new ErrorDto();
        error.setStatusCode(HttpStatus.BAD_REQUEST.value());
        error.setMessage(reason);
        error.putItem("error", HttpStatus.BAD_REQUEST.value() + " " + reason);
        return new ResponseEntity<>(error, HttpStatus.BAD_REQUEST);
    }
}
