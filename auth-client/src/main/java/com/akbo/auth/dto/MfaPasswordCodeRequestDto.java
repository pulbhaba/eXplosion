package com.akbo.auth.dto;

import lombok.Data;
import lombok.ToString;

/** Request confirmed with the current password and a verification or recovery code. */
@Data
public class MfaPasswordCodeRequestDto {
    @ToString.Exclude private String currentPassword;
    @ToString.Exclude private String code;
}
