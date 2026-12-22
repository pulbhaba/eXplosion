package com.akbo.auth.dao.repository;

import com.akbo.auth.dao.entity.EmailVerificationToken;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.Instant;
import java.util.Optional;

public interface EmailVerificationTokenRepository
        extends JpaRepository<EmailVerificationToken, Long> {

    Optional<EmailVerificationToken> findByTokenHash(final String tokenHash);

    /** The most recently created link of {@code userId}, used or not. */
    Optional<EmailVerificationToken> findFirstByUserIdOrderByCreatedAtDesc(final Long userId);

    /**
     * Marks the link used if, in the database at this moment, it is neither used nor expired. A
     * single conditional update, so of two concurrent uses only one changes the row. Returns the
     * number of rows changed (0 or 1).
     */
    @Modifying(flushAutomatically = true, clearAutomatically = true)
    @Query(
            "update EmailVerificationToken t set t.usedAt = :now"
                    + " where t.id = :id and t.usedAt is null and t.expiresAt > :now")
    int consumeIfUsable(@Param("id") final Long id, @Param("now") final Instant now);

    /**
     * Deletes the links of {@code userId} that can no longer be used for anything but an error
     * message (expired ones) and those a newer link replaces (unused ones). Used links that have
     * not expired are kept, so reusing one is reported as such.
     */
    @Modifying(flushAutomatically = true)
    @Query(
            "delete from EmailVerificationToken t where t.userId = :userId"
                    + " and (t.usedAt is null or t.expiresAt <= :now)")
    int deleteReplaceable(@Param("userId") final Long userId, @Param("now") final Instant now);

    /** Deletes every unused link of {@code userId} except {@code keepId}. */
    @Modifying(flushAutomatically = true)
    @Query(
            "delete from EmailVerificationToken t where t.userId = :userId"
                    + " and t.id <> :keepId and t.usedAt is null")
    int deleteOtherUnused(@Param("userId") final Long userId, @Param("keepId") final Long keepId);
}
