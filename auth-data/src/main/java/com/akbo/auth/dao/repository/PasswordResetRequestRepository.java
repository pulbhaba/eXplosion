package com.akbo.auth.dao.repository;

import com.akbo.auth.dao.entity.PasswordChangeRequest;
import com.akbo.auth.dao.entity.User;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.LocalDateTime;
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

    /**
     * Marks the request used if, in the database at this moment, it matches, is neither used nor
     * expired, and was created after {@code notBefore}. A single conditional update, so of two
     * concurrent uses only one sees a row change; the other waits for the row lock and then finds
     * the condition false. Returns the number of rows changed (0 or 1). Clears the persistence
     * context so no entity loaded earlier in the request is reused with stale state. Being a bulk
     * update, it bypasses Envers auditing.
     */
    @Modifying(flushAutomatically = true, clearAutomatically = true)
    @Query(
            "update PasswordChangeRequest pcr set pcr.passwordChanged = true"
                    + " where pcr.id = :id and pcr.randomString = :randomString"
                    + " and (pcr.expired is null or pcr.expired = false)"
                    + " and (pcr.passwordChanged is null or pcr.passwordChanged = false)"
                    + " and pcr.createdTime > :notBefore")
    int consumeIfUsable(
            @Param("id") final Long id,
            @Param("randomString") final String randomString,
            @Param("notBefore") final LocalDateTime notBefore);

    List<PasswordChangeRequest> findByUserAndIdNot(final User user, final Long id);
}
