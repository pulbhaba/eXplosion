package com.akbo.auth.dao.repository;

import com.akbo.auth.dao.entity.PasswordChangeRequest;
import com.akbo.auth.dao.entity.User;
import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.List;
import java.util.Optional;

public interface PasswordResetRequestRepository extends JpaRepository<PasswordChangeRequest, Long> {

    @Query(
            " SELECT pcr\n"
                    + "FROM   PasswordChangeRequest pcr\n"
                    + "WHERE  (pcr.expired is null or pcr.expired = false)\n"
                    + "AND    pcr.id = ?1\n"
                    + "AND    pcr.randomString = ?2\n"
                    + "AND    (pcr.passwordChanged is null or pcr.passwordChanged = false)")
    Optional<PasswordChangeRequest> findOneByIdAndRandomStringNotExpired(
            final Long id, final String randomString);

    /** Locks the request row so that only one use of a reset token can commit. */
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select pcr from PasswordChangeRequest pcr where pcr.id = :id")
    Optional<PasswordChangeRequest> findByIdForUpdate(@Param("id") final Long id);

    List<PasswordChangeRequest> findByUserAndIdNot(final User user, final Long id);
}
