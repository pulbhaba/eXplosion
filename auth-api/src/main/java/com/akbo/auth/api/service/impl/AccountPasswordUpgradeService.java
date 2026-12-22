package com.akbo.auth.api.service.impl;

import com.akbo.auth.dao.entity.User;
import com.akbo.auth.dao.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsPasswordService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.util.Objects;

/**
 * Stores the re-encoded password hash after a successful password sign-in whose stored hash uses an
 * older algorithm or weaker parameters than configured ({@code app.auth.password-hashing.*}). The
 * password sign-in providers call it only after the password was verified.
 *
 * <p>The hash is replaced only while the stored one is still the hash that was verified, so a
 * password change or reset that commits in between is never overwritten. A re-encoding is not a
 * password change: it revokes no tokens or sessions.
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class AccountPasswordUpgradeService implements UserDetailsPasswordService {

    private final UserRepository userRepository;
    private final Clock clock;

    @Override
    @Transactional
    public UserDetails updatePassword(final UserDetails user, final String newPassword) {
        final User account =
                userRepository.findByUsernameForUpdate(user.getUsername()).orElse(null);
        if (account == null || !Objects.equals(account.getPassword(), user.getPassword())) {
            return user;
        }
        account.setPassword(newPassword);
        final User saved = userRepository.save(account);
        // Same as UserServiceImpl#loadUserByUsername: the lock check reads the application clock
        saved.setLockClock(clock);
        log.debug("Re-encoded the stored password hash of account id {}", saved.getId());
        return saved;
    }
}
