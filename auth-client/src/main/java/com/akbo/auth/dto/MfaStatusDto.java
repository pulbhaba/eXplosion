package com.akbo.auth.dto;

import lombok.Data;

import java.time.Instant;

/** Two-factor authentication state of the signed-in account. */
@Data
public class MfaStatusDto {
    private boolean enabled;

    /** When two-factor authentication was enabled; {@code null} while it is off. */
    private Instant enabledAt;

    /** Unused recovery codes; {@code 0} while two-factor authentication is off. */
    private int recoveryCodesRemaining;
}
