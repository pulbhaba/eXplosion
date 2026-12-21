package com.akbo.auth.dto;

import lombok.Data;
import lombok.ToString;

/** Request to start a two-factor authentication setup, confirmed with the current password. */
@Data
public class MfaSetupRequestDto {
    @ToString.Exclude private String currentPassword;
}
