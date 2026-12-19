package com.akbo.auth.api.service.impl;

import com.akbo.auth.api.service.AccountService;
import com.akbo.auth.dao.entity.User;
import com.akbo.auth.dao.entity.UserRole;
import com.akbo.auth.dao.repository.UserRepository;
import com.akbo.auth.dto.AccountDto;
import com.akbo.auth.dto.AccountPasswordChangeDto;
import com.akbo.auth.dto.AccountUpdateDto;
import com.akbo.auth.dto.Role;
import com.akbo.auth.exception.BadRequestException;
import com.akbo.auth.exception.ConflictException;
import com.akbo.auth.exception.ForbiddenException;
import com.akbo.auth.exception.NotFoundException;
import com.akbo.auth.util.AccountFieldPolicy;
import com.akbo.auth.util.PasswordPolicy;
import lombok.extern.slf4j.Slf4j;
import org.springframework.context.annotation.Lazy;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.AuthenticatedPrincipal;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.session.SessionInformation;
import org.springframework.security.core.session.SessionRegistry;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;

import java.util.Comparator;
import java.util.List;

@Slf4j
@Service
public class AccountServiceImpl implements AccountService {

    /** Every stored authorization of the account: password, authorization-code and refresh. */
    static final String DELETE_AUTHORIZATIONS_SQL =
            "DELETE FROM oauth2_authorization WHERE principal_name = ?";

    private static final String ACCOUNT_NOT_FOUND = "Account was not found.";
    private static final String WRONG_CURRENT_PASSWORD = "Current password is incorrect.";
    private static final String EMAIL_IN_USE =
            "This email address is already used by another account.";

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final AuthenticationManager authenticationManager;
    private final JdbcTemplate jdbcTemplate;
    private final TransactionTemplate transactionTemplate;
    private final SessionRegistry sessionRegistry;

    public AccountServiceImpl(
            final UserRepository userRepository,
            final PasswordEncoder passwordEncoder,
            @Lazy final AuthenticationManager authenticationManager,
            final JdbcTemplate jdbcTemplate,
            final PlatformTransactionManager transactionManager,
            final SessionRegistry sessionRegistry) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.authenticationManager = authenticationManager;
        this.jdbcTemplate = jdbcTemplate;
        this.transactionTemplate = new TransactionTemplate(transactionManager);
        this.sessionRegistry = sessionRegistry;
    }

    @Override
    @Transactional(readOnly = true)
    public AccountDto getAccount(final String username) {
        return mapToDto(userRepository.findByUsername(username).orElseThrow(this::notFound));
    }

    @Override
    @Transactional
    public AccountDto updateAccount(final String username, final AccountUpdateDto update) {
        if (!update.getUnsupportedFields().isEmpty()) {
            throw new BadRequestException(
                    "These fields cannot be changed here: "
                            + String.join(", ", update.getUnsupportedFields())
                            + ".");
        }
        // Validate every field before changing any
        final String displayName = AccountFieldPolicy.displayName(update.getDisplayName());
        final String firstName = AccountFieldPolicy.personName("firstName", update.getFirstName());
        final String lastName = AccountFieldPolicy.personName("lastName", update.getLastName());
        final String emailAddress =
                update.isEmailAddressSet()
                        ? AccountFieldPolicy.emailAddress(update.getEmailAddress())
                        : null;

        final User user =
                userRepository.findByUsernameForUpdate(username).orElseThrow(this::notFound);
        if (update.isEmailAddressSet()) {
            if (!emailAddress.equalsIgnoreCase(user.getEmailAddress())
                    && userRepository.existsByEmailAddressIgnoreCaseAndIdNot(
                            emailAddress, user.getId())) {
                throw new ConflictException(EMAIL_IN_USE);
            }
            user.setEmailAddress(emailAddress);
        }
        if (update.isDisplayNameSet()) {
            user.setDisplayName(displayName);
        }
        if (update.isFirstNameSet()) {
            user.setFirstName(firstName);
        }
        if (update.isLastNameSet()) {
            user.setLastName(lastName);
        }
        return mapToDto(userRepository.save(user));
    }

    /**
     * Not transactional on purpose: the current password is checked through the authentication
     * manager, whose failure event records a failed sign-in for the lockout in its own transaction.
     * An enclosing transaction would roll that record back along with this request.
     */
    @Override
    public void changePassword(final String username, final AccountPasswordChangeDto request) {
        if (request.getCurrentPassword() == null || request.getCurrentPassword().isEmpty()) {
            throw new BadRequestException("currentPassword is required.");
        }
        PasswordPolicy.validate(request.getNewPassword());
        verifyCurrentPassword(username, request.getCurrentPassword());

        // Before the change, so no live session can authorise a new code while it runs, and again
        // after it for any session that signed in with the old password in the meantime
        int expired = expireLoginSessions(username);
        final int revoked =
                transactionTemplate.execute(
                        status -> {
                            final User user =
                                    userRepository
                                            .findByUsernameForUpdate(username)
                                            .orElseThrow(this::notFound);
                            user.setPassword(passwordEncoder.encode(request.getNewPassword()));
                            userRepository.save(user);
                            return jdbcTemplate.update(DELETE_AUTHORIZATIONS_SQL, username);
                        });
        expired += expireLoginSessions(username);
        log.info(
                "Account self-service: user={} action=change-password revokedAuthorizations={}"
                        + " expiredSessions={}",
                username,
                revoked,
                expired);
    }

    /**
     * Expires every hosted-login session (form or social login) of the account. The next request on
     * such a session is logged out and sent to the login page, so it can no longer complete the
     * authorization-code flow without the new password.
     */
    private int expireLoginSessions(final String username) {
        int expired = 0;
        for (Object principal : sessionRegistry.getAllPrincipals()) {
            if (!username.equals(principalName(principal))) {
                continue;
            }
            for (SessionInformation session : sessionRegistry.getAllSessions(principal, false)) {
                session.expireNow();
                expired++;
            }
        }
        return expired;
    }

    private static String principalName(final Object principal) {
        if (principal instanceof UserDetails userDetails) {
            return userDetails.getUsername();
        }
        if (principal instanceof AuthenticatedPrincipal authenticated) {
            return authenticated.getName();
        }
        if (principal instanceof java.security.Principal named) {
            return named.getName();
        }
        return String.valueOf(principal);
    }

    private void verifyCurrentPassword(final String username, final String currentPassword) {
        try {
            authenticationManager.authenticate(
                    UsernamePasswordAuthenticationToken.unauthenticated(username, currentPassword));
        } catch (BadCredentialsException ex) {
            throw new ForbiddenException(WRONG_CURRENT_PASSWORD);
        } catch (AuthenticationException ex) {
            // Locked, disabled or expired: the account cannot sign in, so it cannot change this
            throw new ForbiddenException("The account cannot change its password right now.");
        }
    }

    private NotFoundException notFound() {
        return new NotFoundException(ACCOUNT_NOT_FOUND);
    }

    private static AccountDto mapToDto(final User user) {
        final AccountDto dto = new AccountDto();
        dto.setId(user.getId());
        dto.setUsername(user.getUsername());
        dto.setFirstName(user.getFirstName());
        dto.setLastName(user.getLastName());
        dto.setEmailAddress(user.getEmailAddress());
        dto.setDisplayName(user.getDisplayName());
        final List<Role> roles =
                user.getAuthorities() == null
                        ? List.of()
                        : user.getAuthorities().stream()
                                .map(UserRole::getRole)
                                .sorted(Comparator.comparing(Role::name))
                                .toList();
        dto.setRoles(roles);
        dto.setCreatedTime(user.getCreatedTime());
        return dto;
    }
}
