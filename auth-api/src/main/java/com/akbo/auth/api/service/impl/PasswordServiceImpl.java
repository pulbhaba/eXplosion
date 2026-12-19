package com.akbo.auth.api.service.impl;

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
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.Map;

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

    @Value("${app.auth.password-reset-token-ttl:PT15M}")
    private String tokenTtl;

    /**
     * Completes a reset with an emailed token. Like the self-service change, it revokes every
     * stored authorization and login session of the account. The token is single-use: it is checked
     * again under a row lock in the transaction that saves the password, and every other open reset
     * token of the account is expired with it.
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

    /** Runs inside the revocation transaction; any exception rolls the whole change back. */
    private void consumeAndReset(final ResetKey key, final String newPassword) {
        final PasswordChangeRequest resetRequest =
                passwordResetRequestRepository
                        .findByIdForUpdate(key.id())
                        .filter(locked -> isUsable(locked, key.randomString()))
                        .orElseThrow(PasswordServiceImpl::invalidRequest);
        if (isExpired(resetRequest)) {
            throw expiredRequest();
        }
        final User user = resetRequest.getUser();
        user.setPassword(passwordEncoder.encode(newPassword));
        userRepository.save(user);
        resetRequest.setPasswordChanged(true);
        passwordResetRequestRepository.save(resetRequest);
        for (PasswordChangeRequest other :
                passwordResetRequestRepository.findByUserAndIdNot(user, resetRequest.getId())) {
            if (!Boolean.TRUE.equals(other.getExpired())
                    && !Boolean.TRUE.equals(other.getPasswordChanged())) {
                other.setExpired(true);
                passwordResetRequestRepository.save(other);
            }
        }
    }

    private static boolean isUsable(
            final PasswordChangeRequest resetRequest, final String randomString) {
        return randomString.equals(resetRequest.getRandomString())
                && !Boolean.TRUE.equals(resetRequest.getExpired())
                && !Boolean.TRUE.equals(resetRequest.getPasswordChanged());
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

    @Override
    public void RequestPasswordChange(final String username) {
        final var request = new PasswordChangeRequest();
        final var userOptional = userRepository.findByUsername(username);

        // Always generate a random string and "encrypt" it to maintain consistent timing
        // even if the user doesn't exist.
        String randomString = PasswordTools.generateRandomString();
        request.setRandomString(randomString);

        if (userOptional.isPresent()) {
            request.setUser(userOptional.get());
            final var savedRequest = passwordResetRequestRepository.save(request);
            final var idAndString =
                    String.join(
                            "|", savedRequest.getId().toString(), savedRequest.getRandomString());
            final var encryptedKey =
                    PasswordTools.encrypt(PasswordTools.urlAlgorithm, idAndString, symKey);

            passwordResetNotificationService.notify(userOptional.get(), encryptedKey);
        } else {
            // Log for debugging but don't reveal to the user
            log.info("Password reset requested for non-existent user: " + username);
            // Simulate work to prevent timing attacks
            PasswordTools.encrypt(PasswordTools.urlAlgorithm, "0|" + randomString, symKey);
            passwordResetNotificationService.notify(null, "dummy-key");
        }
    }
}
