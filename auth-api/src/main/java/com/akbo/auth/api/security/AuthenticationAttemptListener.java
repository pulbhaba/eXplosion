package com.akbo.auth.api.security;

import com.akbo.auth.api.config.AccountLockoutProperties;
import com.akbo.auth.api.mfa.MfaService;
import com.akbo.auth.api.security.mfa.MfaAuthenticationSuccessEvent;
import com.akbo.auth.dao.entity.User;
import com.akbo.auth.dao.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.context.event.EventListener;
import org.springframework.security.authentication.event.AuthenticationFailureBadCredentialsEvent;
import org.springframework.security.authentication.event.AuthenticationSuccessEvent;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.time.LocalDateTime;

@Component
@RequiredArgsConstructor
public class AuthenticationAttemptListener {

    private final UserRepository userRepository;
    private final AccountLockoutProperties properties;
    private final Clock clock;
    private final MfaService mfaService;

    @EventListener
    @Transactional
    public void onAuthenticationFailure(AuthenticationFailureBadCredentialsEvent event) {
        String username = event.getAuthentication().getName();
        userRepository.findByUsernameForUpdate(username).ifPresent(this::recordFailure);
    }

    /**
     * Ends the failure count. For an account with MFA the password step alone does not: only the
     * second step ({@link MfaAuthenticationSuccessEvent}) does, so wrong codes keep counting.
     */
    @EventListener
    @Transactional
    public void onAuthenticationSuccess(AuthenticationSuccessEvent event) {
        String username = event.getAuthentication().getName();
        if (!(event instanceof MfaAuthenticationSuccessEvent) && mfaService.isEnabled(username)) {
            return;
        }
        userRepository
                .findByUsernameForUpdate(username)
                .ifPresent(
                        user -> {
                            user.setFailedLoginAttempts(0);
                            user.setAccountNonLocked(true);
                            user.setLockedUntil(null);
                            userRepository.save(user);
                        });
    }

    private void recordFailure(User user) {
        LocalDateTime now = LocalDateTime.now(clock);
        if (user.getLockedUntil() != null && !now.isBefore(user.getLockedUntil())) {
            user.setFailedLoginAttempts(0);
            user.setAccountNonLocked(true);
            user.setLockedUntil(null);
        }

        int failedAttempts = user.getFailedLoginAttempts() + 1;
        user.setFailedLoginAttempts(failedAttempts);
        if (failedAttempts >= properties.getMaxFailedAttempts()) {
            user.setAccountNonLocked(false);
            user.setLockedUntil(now.plus(properties.getDuration()));
        }
        userRepository.save(user);
    }
}
