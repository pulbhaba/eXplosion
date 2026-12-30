package com.akbo.auth.api.service.impl;

import com.akbo.auth.api.mfa.MfaService;
import com.akbo.auth.api.service.PasswordService;
import com.akbo.auth.api.service.notification.PasswordResetNotificationService;
import com.akbo.auth.dao.entity.PasswordChangeRequest;
import com.akbo.auth.dao.entity.User;
import com.akbo.auth.dao.repository.PasswordResetRequestRepository;
import com.akbo.auth.dao.repository.UserRepository;
import com.akbo.auth.dto.PasswordChangeDto;
import com.akbo.auth.exception.UnauthorizedException;
import com.akbo.auth.util.PasswordPolicy;
import com.akbo.auth.util.PasswordTools;
import lombok.RequiredArgsConstructor;
import lombok.extern.java.Log;
import org.modelmapper.ModelMapper;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.task.TaskExecutor;
import org.springframework.core.task.TaskRejectedException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.Map;
import java.util.logging.Level;

import javax.crypto.SecretKey;

@Log
@Service
@RequiredArgsConstructor
public class PasswordServiceImpl implements PasswordService {

    private final PasswordResetRequestRepository passwordResetRequestRepository;
    private final UserRepository userRepository;
    private final ModelMapper modelMapper;
    private final PasswordEncoder passwordEncoder;
    private final SecretKey symKey;
    private final PasswordResetNotificationService passwordResetNotificationService;
    private final CredentialRevocation credentialRevocation;
    private final TaskExecutor applicationTaskExecutor;
    private final MfaService mfaService;

    @Value("${app.auth.password-reset-token-ttl:PT15M}")
    private String tokenTtl;

    /**
     * Completes a reset with an emailed token. Like the self-service change, it revokes every
     * stored authorization and login session of the account. The token is single-use: the
     * transaction that saves the password first consumes it with a conditional update that must
     * change exactly one row, and every other open reset token of the account is expired with it.
     */
    @Override
    public Map<String, String> changePassword(final PasswordChangeDto request) {
        PasswordPolicy.validate(request.getNewPassword());
        final ResetKey key = parseKey(request.getRequestKey());
        final PasswordChangeRequest found =
                passwordResetRequestRepository
                        .findOneByIdAndRandomStringNotExpired(key.id(), key.randomString())
                        .orElseThrow(PasswordServiceImpl::invalidRequest);
        if (isExpired(found)) {
            throw expiredRequest();
        }
        final String username = found.getUser().getUsername();

        final CredentialRevocation.Result result =
                credentialRevocation.replaceCredentials(
                        username, () -> consumeAndReset(key, request.getNewPassword()));
        log.info(
                "Password reset: user="
                        + username
                        + " revokedAuthorizations="
                        + result.revokedAuthorizations()
                        + " expiredSessions="
                        + result.expiredSessions());
        return Map.of("message", "Password successfully changed.");
    }

    /**
     * Runs inside the revocation transaction; any exception rolls the whole change back. The token
     * is consumed by one conditional update before anything else changes, and the user is read
     * again afterwards, so nothing depends on entity state loaded earlier in the request.
     */
    private void consumeAndReset(final ResetKey key, final String newPassword) {
        final LocalDateTime notBefore = LocalDateTime.now().minus(Duration.parse(tokenTtl));
        if (passwordResetRequestRepository.consumeIfUsable(key.id(), key.randomString(), notBefore)
                != 1) {
            throw invalidRequest();
        }
        final PasswordChangeRequest resetRequest =
                passwordResetRequestRepository
                        .findById(key.id())
                        .orElseThrow(PasswordServiceImpl::invalidRequest);
        final User user = resetRequest.getUser();
        user.setPassword(passwordEncoder.encode(newPassword));
        // People often reset after too many wrong passwords. With MFA the lock also limits guesses
        // at the code, so only a completed sign-in or time ends it. A lock without an end stays.
        if (user.getLockedUntil() != null && !mfaService.isEnabled(user.getUsername())) {
            user.setFailedLoginAttempts(0);
            user.setAccountNonLocked(true);
            user.setLockedUntil(null);
        }
        userRepository.save(user);
        for (PasswordChangeRequest other :
                passwordResetRequestRepository.findByUserAndIdNot(user, resetRequest.getId())) {
            if (!Boolean.TRUE.equals(other.getExpired())
                    && !Boolean.TRUE.equals(other.getPasswordChanged())) {
                other.setExpired(true);
                passwordResetRequestRepository.save(other);
            }
        }
    }

    /** A key that does not decrypt or parse is reported like an unknown one. */
    private ResetKey parseKey(final String requestKey) {
        if (requestKey == null || requestKey.isBlank()) {
            throw invalidRequest();
        }
        try {
            final String[] idAndString =
                    PasswordTools.decrypt(PasswordTools.urlAlgorithm, requestKey, symKey)
                            .split("\\|");
            if (idAndString.length != 2) {
                throw invalidRequest();
            }
            return new ResetKey(Long.valueOf(idAndString[0]), idAndString[1]);
        } catch (UnauthorizedException ex) {
            throw ex;
        } catch (RuntimeException ex) {
            throw invalidRequest();
        }
    }

    private static UnauthorizedException invalidRequest() {
        return new UnauthorizedException("Your request to change password is invalid.");
    }

    private static UnauthorizedException expiredRequest() {
        return new UnauthorizedException("Your request to change password has expired.");
    }

    private record ResetKey(Long id, String randomString) {}

    private boolean isExpired(PasswordChangeRequest resetRequest) {
        if (Boolean.TRUE.equals(resetRequest.getExpired())) {
            return true;
        }
        LocalDateTime expiryTime = resetRequest.getCreatedTime().plus(Duration.parse(tokenTtl));
        return LocalDateTime.now().isAfter(expiryTime);
    }

    /**
     * Returns before the account is even looked up. Neither the answer nor the time it takes can
     * then tell whether the account exists, has an address, or could be reached.
     */
    @Override
    public void RequestPasswordChange(final String username) {
        try {
            applicationTaskExecutor.execute(
                    () -> {
                        try {
                            createAndSend(username);
                        } catch (RuntimeException ex) {
                            log.log(Level.SEVERE, "Password reset request failed", ex);
                        }
                    });
        } catch (TaskRejectedException ex) {
            log.log(Level.SEVERE, "Password reset request dropped: too many are waiting", ex);
        }
    }

    private void createAndSend(final String username) {
        final User user = userRepository.findByUsername(username).orElse(null);
        if (user == null) {
            log.info("Password reset requested for an account that does not exist");
            return;
        }
        final var request = new PasswordChangeRequest();
        request.setRandomString(PasswordTools.generateRandomString());
        request.setUser(user);
        final var saved = passwordResetRequestRepository.save(request);
        final String key =
                PasswordTools.encrypt(
                        PasswordTools.urlAlgorithm,
                        saved.getId() + "|" + saved.getRandomString(),
                        symKey);
        passwordResetNotificationService.notify(user, key);
    }
}
