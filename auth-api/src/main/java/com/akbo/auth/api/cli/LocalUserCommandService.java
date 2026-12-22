package com.akbo.auth.api.cli;

import com.akbo.auth.api.config.RoleCatalog;
import com.akbo.auth.dao.entity.User;
import com.akbo.auth.dao.entity.UserRole;
import com.akbo.auth.dao.repository.UserMfaRecoveryCodeRepository;
import com.akbo.auth.dao.repository.UserMfaRepository;
import com.akbo.auth.dao.repository.UserRepository;
import com.akbo.auth.dao.repository.UserRoleRepository;
import com.akbo.auth.dto.Role;
import com.akbo.auth.exception.BadRequestException;
import com.akbo.auth.util.PasswordPolicy;
import com.akbo.auth.util.UsernamePolicy;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.transaction.annotation.Transactional;

import java.util.HashSet;
import java.util.Set;
import java.util.stream.Collectors;

/** Transactional account provisioning used only by the headless local-user CLI. */
public class LocalUserCommandService {

    private final UserRepository userRepository;
    private final UserRoleRepository userRoleRepository;
    private final PasswordEncoder passwordEncoder;
    private final UserMfaRepository userMfaRepository;
    private final UserMfaRecoveryCodeRepository recoveryCodeRepository;
    private final JdbcTemplate jdbcTemplate;
    private final RoleCatalog roleCatalog;

    public LocalUserCommandService(
            final UserRepository userRepository,
            final UserRoleRepository userRoleRepository,
            final PasswordEncoder passwordEncoder,
            final UserMfaRepository userMfaRepository,
            final UserMfaRecoveryCodeRepository recoveryCodeRepository,
            final JdbcTemplate jdbcTemplate,
            final RoleCatalog roleCatalog) {
        this.userRepository = userRepository;
        this.userRoleRepository = userRoleRepository;
        this.passwordEncoder = passwordEncoder;
        this.userMfaRepository = userMfaRepository;
        this.recoveryCodeRepository = recoveryCodeRepository;
        this.jdbcTemplate = jdbcTemplate;
        this.roleCatalog = roleCatalog;
    }

    @Transactional
    public UserSummary addUser(
            final String username,
            final String password,
            final Set<String> requestedRoles,
            final String email,
            final String firstName,
            final String lastName,
            final boolean enabled) {
        validateNewUsername(username);
        validatePassword(password);

        if (userRepository.existsByUsernameIgnoreCase(username)) {
            throw duplicateUser(username);
        }

        final User user = new User();
        user.setUsername(username);
        user.setPassword(passwordEncoder.encode(password));
        user.setEmailAddress(email);
        user.setFirstName(firstName);
        user.setLastName(lastName);
        user.setEnabled(enabled);
        user.setAuthorities(resolveRoles(requestedRoles));

        try {
            return toSummary(userRepository.saveAndFlush(user));
        } catch (DataIntegrityViolationException e) {
            throw duplicateUser(username);
        }
    }

    @Transactional
    public UserSummary setEnabled(final String username, final boolean enabled) {
        validateUsername(username);
        final User user =
                userRepository
                        .findByUsername(username)
                        .orElseThrow(
                                () ->
                                        new LocalUserCliException(
                                                "User was not found: " + username + "."));
        user.setEnabled(enabled);
        return toSummary(userRepository.saveAndFlush(user));
    }

    /**
     * Administrator recovery for a lost authenticator: removes the account's MFA state and recovery
     * codes, as {@code MfaService.reset} does, and deletes every stored OAuth2 authorization of the
     * account (refresh tokens included) in the same transaction. Works on the repositories directly
     * so the command line needs no MFA encryption key. Hosted-login sessions live in the running
     * service's memory and cannot be reached from here.
     */
    @Transactional
    public MfaResetSummary resetMfa(final String username) {
        validateUsername(username);
        final User user =
                userRepository
                        .findByUsername(username)
                        .orElseThrow(
                                () ->
                                        new LocalUserCliException(
                                                "User was not found: " + username + "."));
        final int deletedCodes = recoveryCodeRepository.deleteAllByUserId(user.getId());
        final boolean hadMfa =
                userMfaRepository
                                .findByUserIdForUpdate(user.getId())
                                .map(
                                        mfa -> {
                                            userMfaRepository.delete(mfa);
                                            return true;
                                        })
                                .orElse(false)
                        || deletedCodes > 0;
        if (!hadMfa) {
            return new MfaResetSummary(user.getUsername(), false, 0);
        }
        final int revoked =
                jdbcTemplate.update(
                        "DELETE FROM oauth2_authorization WHERE principal_name = ?",
                        user.getUsername());
        return new MfaResetSummary(user.getUsername(), true, revoked);
    }

    private void validateUsername(final String username) {
        if (username == null || username.isBlank()) {
            throw new LocalUserCliException("Username cannot be blank.");
        }
    }

    /**
     * New accounts must meet the {@link UsernamePolicy}. Enabling and disabling only need a
     * non-blank name, so accounts created before the policy can still be managed.
     */
    private void validateNewUsername(final String username) {
        validateUsername(username);
        if (UsernamePolicy.isReserved(username)) {
            throw new LocalUserCliException("Username is reserved: " + username + ".");
        }
        if (!UsernamePolicy.isValid(username)) {
            throw new LocalUserCliException("Invalid username: " + UsernamePolicy.INVALID_MESSAGE);
        }
    }

    private void validatePassword(final String password) {
        try {
            PasswordPolicy.validate(password);
        } catch (BadRequestException e) {
            throw new LocalUserCliException(e.getMessage());
        }
    }

    private Set<UserRole> resolveRoles(final Set<String> requestedRoles) {
        final Set<String> roles =
                requestedRoles == null || requestedRoles.isEmpty()
                        ? Set.of(Role.ROLE_USER)
                        : requestedRoles;
        final Set<UserRole> authorities = new HashSet<>();
        for (final String role : roles) {
            try {
                roleCatalog.require(role);
            } catch (BadRequestException e) {
                throw new LocalUserCliException(e.getMessage());
            }
            final UserRole authority =
                    userRoleRepository
                            .findById(role)
                            .orElseGet(() -> userRoleRepository.saveAndFlush(new UserRole(role)));
            authorities.add(authority);
        }
        return authorities;
    }

    private UserSummary toSummary(final User user) {
        final Set<String> roles =
                user.getAuthorities() == null
                        ? Set.of()
                        : user.getAuthorities().stream()
                                .map(UserRole::getRole)
                                .collect(Collectors.toSet());
        return new UserSummary(user.getUsername(), user.isEnabled(), roles);
    }

    private LocalUserCliException duplicateUser(final String username) {
        return new LocalUserCliException("User already exists: " + username + ".");
    }

    /** Result of {@link #resetMfa}: whether MFA was set up and how many authorizations went. */
    public record MfaResetSummary(String username, boolean hadMfa, int revokedAuthorizations) {}

    public record UserSummary(String username, boolean enabled, Set<String> roles) {
        public UserSummary {
            roles = roles == null ? Set.of() : Set.copyOf(roles);
        }
    }
}
