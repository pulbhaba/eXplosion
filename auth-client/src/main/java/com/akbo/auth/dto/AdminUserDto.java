package com.akbo.auth.dto;

import lombok.Data;

import java.time.LocalDateTime;
import java.util.List;

/** An account as shown to administrators. It never carries the password or any other secret. */
@Data
public class AdminUserDto {
    private Long id;
    private String username;

    /** The account's immutable opaque subject (see {@link AccountDto#getSubject()}). */
    private String subject;

    private String firstName;
    private String lastName;
    private String emailAddress;

    /** Whether the owner proved control of the email address. */
    private boolean emailVerified;

    private String displayName;

    /** The roles the account holds, in a stable order. */
    private List<String> roles;

    private boolean enabled;

    /** Whether sign-in is currently blocked by the failed-login lockout. */
    private boolean locked;

    /** Whether the account has two-step sign-in (TOTP MFA) enabled. */
    private boolean mfaEnabled;

    private LocalDateTime createdTime;
    private LocalDateTime lastUpdatedTime;
}
