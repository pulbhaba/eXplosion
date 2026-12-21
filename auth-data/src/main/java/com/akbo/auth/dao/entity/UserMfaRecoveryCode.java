package com.akbo.auth.dao.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Index;
import jakarta.persistence.Table;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

import java.time.Instant;

/**
 * One single-use MFA recovery code of an account. Only a keyed HMAC-SHA256 hash (hex) of the
 * normalised code is stored; {@code usedAt} is set when the code is consumed. Not audited.
 */
@Getter
@Setter
@Entity
@NoArgsConstructor
@Table(
        name = "user_mfa_recovery_codes",
        indexes = @Index(name = "idx_user_mfa_recovery_codes_user", columnList = "user_id"))
public class UserMfaRecoveryCode {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    @Column(name = "id", nullable = false)
    private Long id;

    @Column(name = "user_id", nullable = false)
    private Long userId;

    @Column(name = "code_hash", nullable = false, length = 64)
    private String codeHash;

    @Column(name = "used_at")
    private Instant usedAt;

    public UserMfaRecoveryCode(final Long userId, final String codeHash) {
        this.userId = userId;
        this.codeHash = codeHash;
    }
}
