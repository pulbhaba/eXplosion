package com.akbo.auth.api.service.impl;

import com.akbo.auth.api.mfa.MfaService;
import com.akbo.auth.api.service.AdminUserService;
import com.akbo.auth.dao.entity.RoleUpdateRequest;
import com.akbo.auth.dao.entity.User;
import com.akbo.auth.dao.entity.UserMfa;
import com.akbo.auth.dao.entity.UserRole;
import com.akbo.auth.dao.repository.RoleUpdateRequestRepository;
import com.akbo.auth.dao.repository.UserMfaRepository;
import com.akbo.auth.dao.repository.UserRepository;
import com.akbo.auth.dao.repository.UserRoleRepository;
import com.akbo.auth.dto.AdminUserDto;
import com.akbo.auth.dto.AdminUserPageDto;
import com.akbo.auth.dto.Role;
import com.akbo.auth.dto.RoleUpdateRequestStatus;
import com.akbo.auth.exception.BadRequestException;
import com.akbo.auth.exception.ConflictException;
import com.akbo.auth.exception.NotFoundException;
import jakarta.persistence.criteria.Join;
import jakarta.persistence.criteria.Predicate;
import jakarta.persistence.criteria.Root;
import jakarta.persistence.criteria.Subquery;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.EnumSet;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

@Slf4j
@Service
@RequiredArgsConstructor
public class AdminUserServiceImpl implements AdminUserService {

    static final int MAX_PAGE_SIZE = 100;
    static final String GRANT_RESOLUTION_REASON = "Role granted through user management.";

    private static final Set<Role> ASSIGNABLE_ROLES =
            EnumSet.of(Role.ROLE_USER, Role.ROLE_EDITOR, Role.ROLE_ADMIN);
    private static final char LIKE_ESCAPE = '!';
    private static final String LAST_ADMIN_ROLE =
            "The last enabled administrator cannot lose ROLE_ADMIN.";
    private static final String LAST_ADMIN_DISABLE =
            "The last enabled administrator cannot be disabled.";
    private static final String OWN_MFA_RESET =
            "Administrators cannot reset their own two-step sign-in; turn it off in the account"
                    + " settings.";
    private static final String MFA_NOT_SET_UP =
            "Two-step sign-in is not enabled for this account.";

    private final UserRepository userRepository;
    private final UserRoleRepository userRoleRepository;
    private final RoleUpdateRequestRepository roleUpdateRequestRepository;
    private final UserMfaRepository userMfaRepository;
    private final MfaService mfaService;
    private final CredentialRevocation credentialRevocation;
    private final Clock clock;

    @Override
    @Transactional(readOnly = true)
    public AdminUserPageDto listUsers(
            final String query,
            final String role,
            final Boolean enabled,
            final int page,
            final int size) {
        if (page < 0) {
            throw new BadRequestException("page must not be negative.");
        }
        if (size < 1 || size > MAX_PAGE_SIZE) {
            throw new BadRequestException("size must be between 1 and " + MAX_PAGE_SIZE + ".");
        }
        if ((long) page * size > Integer.MAX_VALUE) {
            throw new BadRequestException("page is out of range.");
        }
        final Role roleFilter = isBlank(role) ? null : parseAssignableRole(role);
        final String search = isBlank(query) ? null : query.trim();

        // The username is unique, so this order is total and pages never overlap
        final Page<User> users =
                userRepository.findAll(
                        matching(search, roleFilter, enabled),
                        PageRequest.of(page, size, Sort.by(Sort.Order.asc("username"))));
        // One query for the MFA state of the whole page rather than one per account
        final List<Long> ids = users.getContent().stream().map(User::getId).toList();
        final Set<Long> withMfa =
                ids.isEmpty() ? Set.of() : userMfaRepository.findEnabledUserIds(ids);
        return new AdminUserPageDto(
                users.getContent().stream()
                        .map(user -> mapToDto(user, withMfa.contains(user.getId())))
                        .toList(),
                users.getTotalElements(),
                page,
                size);
    }

    @Override
    @Transactional(readOnly = true)
    public AdminUserDto getUser(final String username) {
        final User user =
                userRepository.findByUsername(username).orElseThrow(this::accountNotFound);
        return mapToDto(user, mfaEnabled(user));
    }

    @Override
    @Transactional
    public AdminUserDto grantRole(
            final String adminUsername, final String username, final String roleName) {
        final Role role = parseAssignableRole(roleName);
        lockAccountAdministration();
        final User user = loadForUpdate(username);

        final boolean changed = !hasRole(user, role);
        if (changed) {
            authorities(user).add(roleEntity(role));
            userRepository.save(user);
        }
        // A pending request for the role is now moot; close it as approved so the account's own
        // request history and the admin queue agree with the roles the account holds
        final int resolved = approvePendingRequests(username, role, adminUsername);

        log.info(
                "User management: admin={} target={} action=grant-role role={} changed={}"
                        + " resolvedRequests={}",
                adminUsername,
                username,
                role,
                changed,
                resolved);
        return mapToDto(user, mfaEnabled(user));
    }

    @Override
    @Transactional
    public AdminUserDto revokeRole(
            final String adminUsername, final String username, final String roleName) {
        final Role role = parseAssignableRole(roleName);
        lockAccountAdministration();
        final User user = loadForUpdate(username);

        final boolean changed = hasRole(user, role);
        if (changed) {
            if (role == Role.ROLE_ADMIN) {
                requireAnotherEnabledAdmin(user, LAST_ADMIN_ROLE);
            }
            authorities(user).removeIf(authority -> authority.getRole() == role);
            userRepository.save(user);
        }

        log.info(
                "User management: admin={} target={} action=revoke-role role={} changed={}",
                adminUsername,
                username,
                role,
                changed);
        return mapToDto(user, mfaEnabled(user));
    }

    @Override
    @Transactional
    public AdminUserDto setEnabled(
            final String adminUsername, final String username, final Boolean enabled) {
        if (enabled == null) {
            throw new BadRequestException("enabled is required.");
        }
        lockAccountAdministration();
        final User user = loadForUpdate(username);

        final boolean changed = user.isEnabled() != enabled;
        if (changed) {
            if (!enabled) {
                requireAnotherEnabledAdmin(user, LAST_ADMIN_DISABLE);
            }
            user.setEnabled(enabled);
            userRepository.save(user);
        }

        log.info(
                "User management: admin={} target={} action={} changed={}",
                adminUsername,
                username,
                enabled ? "enable" : "disable",
                changed);
        return mapToDto(user, mfaEnabled(user));
    }

    /**
     * Removes the account's MFA (secret, pending setup, recovery codes) for a user who lost their
     * authenticator and recovery codes. In one transaction with the removal, every stored OAuth2
     * authorization (refresh tokens) of the account is deleted; its login sessions end once that
     * has committed. A pending second sign-in step of the account cannot complete afterwards, as
     * the account no longer has MFA. An administrator's own MFA goes through the self-service
     * disable, which asks for the password and a code.
     */
    @Override
    public AdminUserDto resetMfa(final String adminUsername, final String username) {
        // Revoke under the stored name: the lookup may ignore case, the revocation does not
        final String target =
                userRepository
                        .findByUsername(username)
                        .map(User::getUsername)
                        .orElseThrow(this::accountNotFound);
        final CredentialRevocation.Outcome<AdminUserDto> outcome =
                credentialRevocation.changeThenRevoke(
                        target,
                        () -> {
                            final User user = loadForUpdate(target);
                            if (user.getUsername().equalsIgnoreCase(adminUsername)) {
                                throw new ConflictException(OWN_MFA_RESET);
                            }
                            if (!mfaService.reset(user.getUsername())) {
                                throw new ConflictException(MFA_NOT_SET_UP);
                            }
                            return mapToDto(user, false);
                        });
        log.info(
                "User management: admin={} target={} action=reset-mfa revokedAuthorizations={}"
                        + " expiredSessions={}",
                adminUsername,
                target,
                outcome.result().revokedAuthorizations(),
                outcome.result().expiredSessions());
        return outcome.value();
    }

    /**
     * Serialises every change made through this service on the {@code ROLE_ADMIN} role row. The
     * lock is the first statement of the transaction and is held until it ends, so the
     * last-administrator check below always reads the committed result of any earlier change and no
     * two requests can each remove what the other counted as the remaining administrator.
     */
    private void lockAccountAdministration() {
        if (userRoleRepository.findByRoleForUpdate(Role.ROLE_ADMIN).isEmpty()) {
            userRoleRepository.saveAndFlush(new UserRole(Role.ROLE_ADMIN));
        }
    }

    /** Refuses a change that would leave no enabled account holding {@code ROLE_ADMIN}. */
    private void requireAnotherEnabledAdmin(final User user, final String message) {
        if (user.isEnabled()
                && hasRole(user, Role.ROLE_ADMIN)
                && userRepository.countOtherEnabledWithRole(Role.ROLE_ADMIN, user.getId()) == 0) {
            throw new ConflictException(message);
        }
    }

    private int approvePendingRequests(
            final String username, final Role role, final String adminUsername) {
        final List<RoleUpdateRequest> pending =
                roleUpdateRequestRepository.findByUserUsernameAndRequestedRoleAndStatus(
                        username, role, RoleUpdateRequestStatus.PENDING);
        for (RoleUpdateRequest request : pending) {
            request.setStatus(RoleUpdateRequestStatus.APPROVED);
            request.setResolvedBy(adminUsername);
            request.setResolvedAt(LocalDateTime.now(clock));
            request.setResolutionReason(GRANT_RESOLUTION_REASON);
        }
        roleUpdateRequestRepository.saveAll(pending);
        return pending.size();
    }

    private User loadForUpdate(final String username) {
        return userRepository.findByUsernameForUpdate(username).orElseThrow(this::accountNotFound);
    }

    private UserRole roleEntity(final Role role) {
        return userRoleRepository
                .findById(role)
                .orElseGet(() -> userRoleRepository.saveAndFlush(new UserRole(role)));
    }

    private NotFoundException accountNotFound() {
        return new NotFoundException("Account was not found.");
    }

    private static Role parseAssignableRole(final String roleName) {
        for (Role role : ASSIGNABLE_ROLES) {
            if (role.name().equals(roleName)) {
                return role;
            }
        }
        throw new BadRequestException("role must be one of ROLE_USER, ROLE_EDITOR, ROLE_ADMIN.");
    }

    private static Specification<User> matching(
            final String search, final Role role, final Boolean enabled) {
        return (root, query, builder) -> {
            final List<Predicate> predicates = new ArrayList<>();
            if (search != null) {
                final String pattern = "%" + escapeLike(search.toLowerCase(Locale.ROOT)) + "%";
                predicates.add(
                        builder.or(
                                builder.like(
                                        builder.lower(root.get("username")), pattern, LIKE_ESCAPE),
                                builder.like(
                                        builder.lower(root.get("emailAddress")),
                                        pattern,
                                        LIKE_ESCAPE),
                                builder.like(
                                        builder.lower(root.get("firstName")), pattern, LIKE_ESCAPE),
                                builder.like(
                                        builder.lower(root.get("lastName")), pattern, LIKE_ESCAPE),
                                builder.like(
                                        builder.lower(root.get("displayName")),
                                        pattern,
                                        LIKE_ESCAPE)));
            }
            if (role != null) {
                final Subquery<Long> holders = query.subquery(Long.class);
                final Root<User> holder = holders.from(User.class);
                final Join<User, UserRole> authority = holder.join("authorities");
                holders.select(holder.get("id"))
                        .where(
                                builder.equal(holder.get("id"), root.get("id")),
                                builder.equal(authority.get("role"), role));
                predicates.add(builder.exists(holders));
            }
            if (enabled != null) {
                predicates.add(builder.equal(root.get("enabled"), enabled));
            }
            return builder.and(predicates.toArray(Predicate[]::new));
        };
    }

    private static String escapeLike(final String value) {
        final StringBuilder escaped = new StringBuilder(value.length());
        for (char character : value.toCharArray()) {
            if (character == LIKE_ESCAPE || character == '%' || character == '_') {
                escaped.append(LIKE_ESCAPE);
            }
            escaped.append(character);
        }
        return escaped.toString();
    }

    private static Set<UserRole> authorities(final User user) {
        if (user.getAuthorities() == null) {
            user.setAuthorities(new HashSet<>());
        }
        return user.getAuthorities();
    }

    private static boolean hasRole(final User user, final Role role) {
        return user.getAuthorities() != null
                && user.getAuthorities().stream()
                        .anyMatch(authority -> authority.getRole() == role);
    }

    private static boolean isBlank(final String value) {
        return value == null || value.isBlank();
    }

    private boolean mfaEnabled(final User user) {
        return userMfaRepository.findById(user.getId()).map(UserMfa::isEnabled).orElse(false);
    }

    private AdminUserDto mapToDto(final User user, final boolean mfaEnabled) {
        final AdminUserDto dto = new AdminUserDto();
        dto.setId(user.getId());
        dto.setUsername(user.getUsername());
        dto.setSubject(user.getSubject());
        dto.setFirstName(user.getFirstName());
        dto.setLastName(user.getLastName());
        dto.setEmailAddress(user.getEmailAddress());
        dto.setDisplayName(user.getDisplayName());
        dto.setRoles(
                user.getAuthorities() == null
                        ? List.of()
                        : user.getAuthorities().stream()
                                .map(UserRole::getRole)
                                .sorted(Comparator.comparing(Role::name))
                                .toList());
        dto.setEnabled(user.isEnabled());
        dto.setLocked(user.isLockedAt(LocalDateTime.now(clock)));
        dto.setMfaEnabled(mfaEnabled);
        dto.setCreatedTime(user.getCreatedTime());
        dto.setLastUpdatedTime(user.getLastUpdatedTime());
        return dto;
    }
}
