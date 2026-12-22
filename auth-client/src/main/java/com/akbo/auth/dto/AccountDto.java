package com.akbo.auth.dto;

import lombok.Data;

import java.time.LocalDateTime;
import java.util.List;

/** The signed-in account as returned to its owner. It never carries the password. */
@Data
public class AccountDto {
    private Long id;
    private String username;

    /**
     * The account's immutable opaque subject: the {@code sub} of tokens for clients with the {@code
     * opaque} subject type. Never changes, unlike the username.
     */
    private String subject;

    private String firstName;
    private String lastName;
    private String emailAddress;

    /** Whether the owner proved control of the email address. */
    private boolean emailVerified;

    /** The pen name shown to other users, or {@code null} when the account has none. */
    private String displayName;

    /** The roles the account holds, in a stable order. */
    private List<String> roles;

    private LocalDateTime createdTime;
}
