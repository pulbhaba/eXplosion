package com.akbo.auth.dao.repository;

import com.akbo.auth.dao.entity.UserMfaRecoveryCode;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.Optional;

public interface UserMfaRecoveryCodeRepository extends JpaRepository<UserMfaRecoveryCode, Long> {

    /** Number of recovery codes of {@code userId} that have not been used yet. */
    long countByUserIdAndUsedAtIsNull(final Long userId);

    /** An unused recovery code of {@code userId} with the given hash. */
    Optional<UserMfaRecoveryCode> findFirstByUserIdAndCodeHashAndUsedAtIsNull(
            final Long userId, final String codeHash);

    /** Deletes every recovery code of {@code userId}, used or not. */
    @Modifying(flushAutomatically = true)
    @Query("delete from UserMfaRecoveryCode c where c.userId = :userId")
    int deleteAllByUserId(@Param("userId") final Long userId);
}
