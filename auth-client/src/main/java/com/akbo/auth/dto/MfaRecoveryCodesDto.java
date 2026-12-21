package com.akbo.auth.dto;

import lombok.Data;
import lombok.ToString;

import java.util.List;

/** New single-use recovery codes, shown once. */
@Data
public class MfaRecoveryCodesDto {
    @ToString.Exclude private List<String> recoveryCodes;
}
