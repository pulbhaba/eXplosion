package com.akbo.auth.api.service.impl;

import com.akbo.auth.api.config.EmailVerificationProperties;
import com.akbo.auth.api.service.EmailVerificationService;
import com.akbo.auth.api.service.notification.EmailVerificationNotificationService;
import com.akbo.auth.dao.entity.EmailVerificationToken;
import com.akbo.auth.dao.entity.User;
import com.akbo.auth.dao.repository.EmailVerificationTokenRepository;
import com.akbo.auth.dao.repository.UserRepository;
import com.akbo.auth.exception.BadRequestException;
import com.akbo.auth.exception.ConflictException;
import com.akbo.auth.exception.NotFoundException;
import com.akbo.auth.exception.TooManyRequestsException;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;

/**
 * Email verification links, built like the password-reset links but stored more strictly.
 *
 * <ul>
 *   <li>The token is 32 bytes from a {@link SecureRandom} (Base64url, 43 characters). Only its
 *       SHA-256 hash is stored, so the database never holds a usable link.
 *   <li>The link expires after {@code app.auth.email-verification.token-ttl} and is single-use: it
 *       is consumed by one conditional update that must change exactly one row, in the transaction
 *       that marks the address verified.
 *   <li>It is bound to the address it was sent to. The account row is locked while it is used, so
 *       an address change and a verification never interleave; once the address differs the link is
 *       refused.
 *   <li>A new link replaces the account's unused ones, and an account can ask for one only every
 *       {@code app.auth.email-verification.resend-interval}. The public endpoint that uses links is
 *       also rate limited per client address ({@code PublicEndpointRateLimitFilter}).
 * </ul>
 */
@Slf4j
@Service
public class EmailVerificationServiceImpl implements EmailVerificationService {

    static final String NO_ADDRESS = "The account has no email address to verify.";
    static final String ALREADY_VERIFIED = "The email address is already verified.";
    static final String TOO_SOON =
            "A verification link was sent recently. Wait a moment before asking for another.";
    static final String INVALID_LINK = "This email verification link is invalid.";
    static final String USED_LINK = "This email verification link has already been used.";
    static final String EXPIRED_LINK =
            "This email verification link has expired. Ask for a new one.";
    static final String ADDRESS_CHANGED =
            "This email verification link was sent to an address the account no longer uses.";

    private static final int TOKEN_BYTES = 32;

    private final UserRepository userRepository;
    private final EmailVerificationTokenRepository tokenRepository;
    private final EmailVerificationNotificationService notificationService;
    private final EmailVerificationProperties properties;
    private final TransactionTemplate transactionTemplate;
    private final Clock clock;
    private final SecureRandom random = new SecureRandom();

    public EmailVerificationServiceImpl(
            final UserRepository userRepository,
            final EmailVerificationTokenRepository tokenRepository,
            final EmailVerificationNotificationService notificationService,
            final EmailVerificationProperties properties,
            final PlatformTransactionManager transactionManager,
            final Clock clock) {
        this.userRepository = userRepository;
        this.tokenRepository = tokenRepository;
        this.notificationService = notificationService;
        this.properties = properties;
        this.transactionTemplate = new TransactionTemplate(transactionManager);
        this.clock = clock;
    }

    @Override
    public void requestVerification(final String username) {
        final String token = newToken();
        // Stored in its own transaction; the message is sent only once the link is committed
        final User user =
                transactionTemplate.execute(status -> storeLink(username, tokenHash(token)));
        notificationService.notify(user, user.getEmailAddress(), link(token));
        log.info("Email verification: user={} action=link-sent", user.getUsername());
    }

    private User storeLink(final String username, final String tokenHash) {
        final User user =
                userRepository
                        .findByUsernameForUpdate(username)
                        .orElseThrow(() -> new NotFoundException("Account was not found."));
        final String emailAddress = user.getEmailAddress();
        if (emailAddress == null || emailAddress.isBlank()) {
            throw new ConflictException(NO_ADDRESS);
        }
        if (user.isEmailVerified()) {
            throw new ConflictException(ALREADY_VERIFIED);
        }
        final Instant now = clock.instant();
        tokenRepository
                .findFirstByUserIdOrderByCreatedAtDesc(user.getId())
                .filter(
                        latest ->
                                latest.getCreatedAt()
                                        .plus(properties.getResendInterval())
                                        .isAfter(now))
                .ifPresent(
                        latest -> {
                            throw new TooManyRequestsException(TOO_SOON);
                        });
        tokenRepository.deleteReplaceable(user.getId(), now);
        tokenRepository.save(
                new EmailVerificationToken(
                        user.getId(),
                        tokenHash,
                        emailAddress,
                        now,
                        now.plus(properties.getTokenTtl())));
        return user;
    }

    @Override
    public void verify(final String token) {
        if (token == null || token.isBlank()) {
            throw new BadRequestException(INVALID_LINK);
        }
        final String username =
                transactionTemplate.execute(status -> consume(tokenHash(token.trim())));
        log.info("Email verification: user={} action=verified", username);
    }

    private String consume(final String tokenHash) {
        final EmailVerificationToken link =
                tokenRepository
                        .findByTokenHash(tokenHash)
                        .orElseThrow(() -> new BadRequestException(INVALID_LINK));
        final Instant now = clock.instant();
        if (link.getUsedAt() != null) {
            throw new BadRequestException(USED_LINK);
        }
        if (!link.getExpiresAt().isAfter(now)) {
            throw new BadRequestException(EXPIRED_LINK);
        }
        // Of two concurrent uses only one changes the row; the other is reported as used
        if (tokenRepository.consumeIfUsable(link.getId(), now) != 1) {
            throw new BadRequestException(USED_LINK);
        }
        // Locked like the self-service address change, so the comparison below cannot race it.
        // Any exception from here on rolls the consumption back with the rest.
        final User user =
                userRepository
                        .findByIdForUpdate(link.getUserId())
                        .orElseThrow(() -> new BadRequestException(INVALID_LINK));
        if (!link.getEmailAddress().equals(user.getEmailAddress())) {
            throw new BadRequestException(ADDRESS_CHANGED);
        }
        user.setEmailVerified(true);
        userRepository.save(user);
        tokenRepository.deleteOtherUnused(user.getId(), link.getId());
        return user.getUsername();
    }

    private String newToken() {
        final byte[] bytes = new byte[TOKEN_BYTES];
        random.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private String link(final String token) {
        String base = properties.getLinkBaseUrl();
        while (base.endsWith("/")) {
            base = base.substring(0, base.length() - 1);
        }
        return base + "/" + token;
    }

    /** SHA-256 (hex) of the token: the only form of it that is stored. */
    static String tokenHash(final String token) {
        try {
            return HexFormat.of()
                    .formatHex(
                            MessageDigest.getInstance("SHA-256")
                                    .digest(token.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 is not available", ex);
        }
    }
}
