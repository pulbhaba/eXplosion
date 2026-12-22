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
 * A social-login identity linked to a local account: the provider's registration id (for example
 * {@code google}) and the provider's stable subject for the user. A sign-in with a linked identity
 * reaches its account directly; an unlinked identity is linked or refused by the social linking
 * policy. Each identity is linked to at most one account. Not audited; rows are removed with their
 * account (ON DELETE CASCADE in the V8 migration).
 */
@Getter
@Setter
@Entity
@NoArgsConstructor
@Table(
        name = "user_federated_identities",
        uniqueConstraints =
                @UniqueConstraint(
                        name = FederatedIdentity.PROVIDER_SUBJECT_CONSTRAINT,
                        columnNames = {"provider", "provider_subject"}),
        indexes = @Index(name = "idx_user_federated_identities_user", columnList = "user_id"))
public class FederatedIdentity {

    /** Name of the unique constraint on the provider and subject, the same in the V8 migration. */
    public static final String PROVIDER_SUBJECT_CONSTRAINT =
            "uk_user_federated_identities_provider_subject";

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    @Column(name = "id", nullable = false)
    private Long id;

    @Column(name = "user_id", nullable = false)
    private Long userId;

    @Column(name = "provider", nullable = false, length = 64)
    private String provider;

    @Column(name = "provider_subject", nullable = false)
    private String providerSubject;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    public FederatedIdentity(
            final Long userId,
            final String provider,
            final String providerSubject,
            final Instant createdAt) {
        this.userId = userId;
        this.provider = provider;
        this.providerSubject = providerSubject;
        this.createdAt = createdAt;
    }
}
