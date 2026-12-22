package com.akbo.auth.dao.entity;

import jakarta.persistence.*;
import lombok.AccessLevel;
import lombok.EqualsAndHashCode;
import lombok.Getter;
import lombok.Setter;
import org.hibernate.annotations.BatchSize;
import org.hibernate.annotations.ColumnDefault;
import org.hibernate.envers.Audited;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.oauth2.core.user.OAuth2User;

import java.time.Clock;
import java.time.LocalDateTime;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;

@Setter
@Entity
@Audited(withModifiedFlag = true)
@Table(
        name = "users",
        uniqueConstraints = {
            @UniqueConstraint(columnNames = {"username"}),
            @UniqueConstraint(
                    name = User.SUBJECT_CONSTRAINT,
                    columnNames = {"subject"})
        })
@EqualsAndHashCode(callSuper = true)
public class User extends AbstractEntity implements UserDetails, OAuth2User {

    /** Name of the unique constraint on {@code subject}, the same in the V5 migration. */
    public static final String SUBJECT_CONSTRAINT = "uk_users_subject";

    /** Length of {@link #subject}: a UUID in its 36-character text form. */
    public static final int SUBJECT_LENGTH = 36;

    /**
     * The account's immutable, opaque public identifier: a random UUID assigned when the account is
     * first stored, never changed and never reused. Tokens of clients with the {@code opaque}
     * subject type carry it as {@code sub}. Unlike the username, display name and email address, it
     * is not an editable attribute, so it has no setter.
     */
    @Getter
    @Setter(AccessLevel.NONE)
    @Column(nullable = false, updatable = false, length = SUBJECT_LENGTH)
    private String subject;

    @Getter private String username;
    @Getter private String password;
    @Getter private String firstName;
    @Getter private String lastName;
    @Getter private String emailAddress;

    /**
     * Whether the owner proved control of {@link #emailAddress}: set by the email verification
     * flow, or when a social sign-up creates the account from a provider-verified address. Any
     * change of the address clears it (see {@link #setEmailAddress}). Accounts that existed before
     * the V8 migration start unverified.
     */
    @Getter
    @Column(nullable = false)
    @ColumnDefault("false")
    private boolean emailVerified;

    @Getter private String phoneNumber;

    /**
     * Optional pen name shown to other users and issued as the access token's {@code name} claim.
     * The policy allows 50 code points; the column holds 200 units so the value fits whether the
     * database counts characters (MySQL utf8mb4) or UTF-16 units (H2). Nullable: accounts created
     * before the pen name feature have none.
     */
    @Getter
    @Column(length = 200)
    private String displayName;

    private Boolean enabled = true;
    private Boolean accountNonExpired = true;
    private Boolean credentialsNonExpired = true;
    @Getter private Boolean accountNonLocked = true;
    @Getter private int failedLoginAttempts;
    @Getter private LocalDateTime lockedUntil;

    // Loaded for a whole result page in one select rather than one select per account
    @Getter
    @BatchSize(size = 100)
    @ManyToMany(fetch = FetchType.EAGER)
    @JoinTable(
            name = "user_roles",
            joinColumns = @JoinColumn(name = "user_id"),
            inverseJoinColumns = @JoinColumn(name = "role"))
    private Set<UserRole> authorities;

    @Transient private Map<String, Object> attributes;

    /**
     * Clock the lock check reads, the application clock that also wrote {@code lockedUntil}. Not
     * persisted; an account loaded without one is checked against the UTC system clock, the zone
     * the lockout stores {@code lockedUntil} in.
     */
    private transient Clock lockClock;

    /** Gives a new account its subject; an account that already has one keeps it. */
    @PrePersist
    void assignSubject() {
        if (subject == null) {
            subject = UUID.randomUUID().toString();
        }
    }

    /**
     * Sets the email address. A different address (any change, including letter case) is not
     * verified, so the account's verification is cleared; setting the same address keeps it. Every
     * path that changes the address (self-service, administration, the command line) goes through
     * here.
     */
    public void setEmailAddress(final String emailAddress) {
        if (!Objects.equals(this.emailAddress, emailAddress)) {
            this.emailVerified = false;
        }
        this.emailAddress = emailAddress;
    }

    @Override
    public Map<String, Object> getAttributes() {
        return attributes;
    }

    @Override
    public String getName() {
        return username;
    }

    @Override
    public boolean isAccountNonExpired() {
        return accountNonExpired;
    }

    @Override
    public boolean isAccountNonLocked() {
        return !isLockedAt(LocalDateTime.now(lockClock == null ? Clock.systemUTC() : lockClock));
    }

    /**
     * Whether the failed-login lockout blocks sign-in at {@code now}, a time in the zone of {@code
     * lockedUntil} (UTC). A lock without an end never expires on its own.
     */
    public boolean isLockedAt(final LocalDateTime now) {
        return !accountNonLocked && (lockedUntil == null || lockedUntil.isAfter(now));
    }

    @Override
    public boolean isCredentialsNonExpired() {
        return credentialsNonExpired;
    }

    @Override
    public boolean isEnabled() {
        return enabled;
    }
}
