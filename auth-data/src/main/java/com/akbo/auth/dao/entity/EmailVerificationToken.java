package com.akbo.auth.dao.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Index;
import jakarta.persistence.Table;
import jakarta.persistence.UniqueConstraint;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

import java.time.Instant;

/**
 * One email verification link sent to an account. Only the SHA-256 hash (hex) of the link's random
 * token is stored, so the table cannot be used to verify an address. The token is bound to the
 * address it was sent to: once the account's address differs, the link no longer verifies it. It
 * expires at {@code expiresAt} and can be used once ({@code usedAt}). Not audited; rows are removed
 * with their account (ON DELETE CASCADE in the V8 migration).
 */
@Getter
@Setter
@Entity
@NoArgsConstructor
@Table(
        name = "email_verification_tokens",
        uniqueConstraints =
                @UniqueConstraint(
                        name = EmailVerificationToken.TOKEN_HASH_CONSTRAINT,
                        columnNames = "token_hash"),
        indexes = @Index(name = "idx_email_verification_tokens_user", columnList = "user_id"))
public class EmailVerificationToken {

    /** Name of the unique constraint on {@code token_hash}, the same in the V8 migration. */
    public static final String TOKEN_HASH_CONSTRAINT = "uk_email_verification_tokens_token_hash";

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    @Column(name = "id", nullable = false)
    private Long id;

    @Column(name = "user_id", nullable = false)
    private Long userId;

    @Column(name = "token_hash", nullable = false, length = 64)
    private String tokenHash;

    /** The address the link was sent to. */
    @Column(name = "email_address", nullable = false)
    private String emailAddress;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    @Column(name = "expires_at", nullable = false)
    private Instant expiresAt;

    @Column(name = "used_at")
    private Instant usedAt;

    public EmailVerificationToken(
            final Long userId,
            final String tokenHash,
            final String emailAddress,
            final Instant createdAt,
            final Instant expiresAt) {
        this.userId = userId;
        this.tokenHash = tokenHash;
        this.emailAddress = emailAddress;
        this.createdAt = createdAt;
        this.expiresAt = expiresAt;
    }
}
