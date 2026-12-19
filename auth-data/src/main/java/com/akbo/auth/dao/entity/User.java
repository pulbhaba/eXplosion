package com.akbo.auth.dao.entity;

import jakarta.persistence.*;
import lombok.EqualsAndHashCode;
import lombok.Getter;
import lombok.Setter;
import org.hibernate.annotations.BatchSize;
import org.hibernate.envers.Audited;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.oauth2.core.user.OAuth2User;

import java.time.LocalDateTime;
import java.util.Map;
import java.util.Set;

@Setter
@Entity
@Audited(withModifiedFlag = true)
@Table(
        name = "users",
        uniqueConstraints = {@UniqueConstraint(columnNames = {"username"})})
@EqualsAndHashCode(callSuper = true)
public class User extends AbstractEntity implements UserDetails, OAuth2User {

    @Getter private String username;
    @Getter private String password;
    @Getter private String firstName;
    @Getter private String lastName;
    @Getter private String emailAddress;
    @Getter private String phoneNumber;

    /**
     * Optional pen name shown to other users and issued as the access token's {@code name} claim.
     * The policy allows 50 code points; the column holds 200 units so the value fits whether the
     * database counts characters (MySQL utf8mb4) or UTF-16 units (H2). Nullable, so {@code
     * ddl-auto=update} adds the column to an existing table with every row left unset.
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
        return accountNonLocked
                || (lockedUntil != null && !lockedUntil.isAfter(LocalDateTime.now()));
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
