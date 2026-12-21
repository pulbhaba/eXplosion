package com.akbo.auth.dto;

import lombok.Data;
import lombok.ToString;

/**
 * A started two-factor authentication setup: the TOTP secret for manual entry (Base32) and the
 * {@code otpauth://} URI for a QR code. Shown once.
 */
@Data
public class MfaSetupDto {
    @ToString.Exclude private String secret;
    @ToString.Exclude private String otpauthUri;
}
