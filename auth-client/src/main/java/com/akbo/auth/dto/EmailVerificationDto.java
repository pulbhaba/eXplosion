package com.akbo.auth.dto;

import lombok.Data;

/** Body of {@code POST /public/email-verification}: the token from the verification link. */
@Data
public class EmailVerificationDto {
    private String token;
}
