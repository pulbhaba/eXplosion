package com.akbo.auth.api.cli;

import com.akbo.auth.dao.entity.User;
import com.akbo.auth.dao.entity.UserRole;
import com.akbo.auth.dao.repository.UserRepository;
import com.akbo.auth.dao.repository.UserRoleRepository;
import com.akbo.auth.dto.Role;
import com.akbo.auth.exception.BadRequestException;
import com.akbo.auth.util.PasswordPolicy;
import com.akbo.auth.util.UsernamePolicy;
import org.springframework.dao.DataIntegrityViolationException;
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

    public LocalUserCommandService(
            final UserRepository userRepository,
            final UserRoleRepository userRoleRepository,
            final PasswordEncoder passwordEncoder) {
        this.userRepository = userRepository;
        this.userRoleRepository = userRoleRepository;
        this.passwordEncoder = passwordEncoder;
    }

    @Transactional
    public UserSummary addUser(
            final String username,
            final String password,
            final Set<Role> requestedRoles,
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

    private Set<UserRole> resolveRoles(final Set<Role> requestedRoles) {
        final Set<Role> roles =
                requestedRoles == null || requestedRoles.isEmpty()
                        ? Set.of(Role.ROLE_USER)
                        : requestedRoles;
        final Set<UserRole> authorities = new HashSet<>();
        for (final Role role : roles) {
            final UserRole authority =
                    userRoleRepository
                            .findById(role)
                            .orElseGet(() -> userRoleRepository.saveAndFlush(new UserRole(role)));
            authorities.add(authority);
        }
        return authorities;
    }

    private UserSummary toSummary(final User user) {
        final Set<Role> roles =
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

    public record UserSummary(String username, boolean enabled, Set<Role> roles) {
        public UserSummary {
            roles = roles == null ? Set.of() : Set.copyOf(roles);
        }
    }
}
