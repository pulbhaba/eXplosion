package com.akbo.auth.aspect;

import com.akbo.auth.dto.ErrorDto;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ControllerAdvice;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.client.HttpStatusCodeException;

@ControllerAdvice
public class GlobalExceptionHandler {

    @ExceptionHandler(HttpStatusCodeException.class)
    public ResponseEntity<ErrorDto> handleException(HttpStatusCodeException e) {
        final ErrorDto error = new ErrorDto();
        error.setStatusCode(e.getRawStatusCode());
        error.setMessage(e.getStatusText());
        error.putItem("error", e.getMessage());
        return new ResponseEntity<>(error, e.getStatusCode());
    }
}
