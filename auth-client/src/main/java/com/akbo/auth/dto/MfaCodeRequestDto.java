package com.akbo.auth.dto;

import lombok.Data;
import lombok.ToString;

/** Request carrying a verification code from the authenticator app. */
@Data
public class MfaCodeRequestDto {
    @ToString.Exclude private String code;
}
