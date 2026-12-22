package com.akbo.auth.dao.repository;

import com.akbo.auth.dao.entity.User;
import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.List;
import java.util.Optional;

public interface UserRepository extends JpaRepository<User, Long>, JpaSpecificationExecutor<User> {

    // @Query("select u, r from User u join Role r on r.user_id=u.id where
    // u.username=?1")
    Optional<User> findByUsername(final String username);

    /**
     * The current username of the account whose immutable subject is {@code subject}, if any.
     * Bearer tokens with an opaque subject are resolved to their account this way.
     */
    @Query("select u.username from User u where u.subject = :subject")
    Optional<String> findUsernameBySubject(@Param("subject") final String subject);

    /** The immutable subject of the account named {@code username}, if any. */
    @Query("select u.subject from User u where u.username = :username")
    Optional<String> findSubjectByUsername(@Param("username") final String username);

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select u from User u where u.username = :username")
    Optional<User> findByUsernameForUpdate(@Param("username") final String username);

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select u from User u where u.id = :id")
    Optional<User> findByIdForUpdate(@Param("id") final Long id);

    /** The accounts whose email address is {@code emailAddress}, ignoring case. */
    List<User> findByEmailAddressIgnoreCase(final String emailAddress);

    /** The accounts whose username is {@code username}, ignoring case. */
    List<User> findByUsernameIgnoreCase(final String username);

    /**
     * Whether any account uses {@code username}, ignoring case. Usernames are unique ignoring case
     * on every database, not only where the column collation is case-insensitive.
     */
    boolean existsByUsernameIgnoreCase(final String username);

    /** Whether any account uses {@code emailAddress}, ignoring case. */
    boolean existsByEmailAddressIgnoreCase(final String emailAddress);

    /** Whether an account other than {@code userId} uses {@code emailAddress}, ignoring case. */
    boolean existsByEmailAddressIgnoreCaseAndIdNot(final String emailAddress, final Long userId);

    /** Counts the enabled accounts holding {@code role}, leaving out the account {@code userId}. */
    @Query(
            "select count(distinct u) from User u join u.authorities a"
                    + " where a.role = :role and u.enabled = true and u.id <> :userId")
    long countOtherEnabledWithRole(
            @Param("role") final String role, @Param("userId") final Long userId);
}
