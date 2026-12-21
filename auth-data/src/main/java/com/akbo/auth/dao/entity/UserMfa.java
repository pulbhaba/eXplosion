package com.akbo.auth.dao.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;
import org.hibernate.annotations.CreationTimestamp;
import org.hibernate.annotations.UpdateTimestamp;

import java.time.Instant;
import java.time.LocalDateTime;

/**
 * Multi-factor authentication state of one account, keyed by the account id.
 *
 * <p>Both secrets are stored encrypted. {@code pendingSecret} holds a secret whose setup has
 * started but has not been confirmed with a code yet; {@code secret} holds the active one once MFA
 * is enabled. {@code lastUsedStep} is the TOTP time step of the last accepted code, so a code
 * cannot be used twice. Not audited.
 */
@Getter
@Setter
@Entity
@NoArgsConstructor
@Table(name = "user_mfa")
public class UserMfa {

    @Id
    @Column(name = "user_id", nullable = false)
    private Long userId;

    @Column(name = "secret")
    private String secret;

    @Column(name = "pending_secret")
    private String pendingSecret;

    @Column(name = "enabled", nullable = false)
    private boolean enabled;

    @Column(name = "enabled_at")
    private Instant enabledAt;

    @Column(name = "last_used_step")
    private Long lastUsedStep;

    @CreationTimestamp
    @Column(name = "created_time", columnDefinition = "datetime")
    private LocalDateTime createdTime;

    @UpdateTimestamp
    @Column(name = "last_updated_time", columnDefinition = "datetime")
    private LocalDateTime lastUpdatedTime;

    public UserMfa(final Long userId) {
        this.userId = userId;
    }
}
