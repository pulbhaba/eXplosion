package com.akbo.auth.dao.repository;

import com.akbo.auth.dao.entity.UserMfa;
import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.Collection;
import java.util.Optional;
import java.util.Set;

public interface UserMfaRepository extends JpaRepository<UserMfa, Long> {

    /** Loads the MFA state of {@code userId} and locks its row until the transaction ends. */
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select m from UserMfa m where m.userId = :userId")
    Optional<UserMfa> findByUserIdForUpdate(@Param("userId") final Long userId);

    /** The ids among {@code userIds} of the accounts that have MFA enabled, in one query. */
    @Query("select m.userId from UserMfa m where m.enabled = true and m.userId in :userIds")
    Set<Long> findEnabledUserIds(@Param("userIds") final Collection<Long> userIds);
}
