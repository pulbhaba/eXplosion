package com.akbo.auth.dao.repository;

import com.akbo.auth.dao.entity.User;
import com.akbo.auth.dto.Role;
import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.Optional;

public interface UserRepository extends JpaRepository<User, Long>, JpaSpecificationExecutor<User> {

    // @Query("select u, r from User u join Role r on r.user_id=u.id where
    // u.username=?1")
    Optional<User> findByUsername(final String username);

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select u from User u where u.username = :username")
    Optional<User> findByUsernameForUpdate(@Param("username") final String username);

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
            @Param("role") final Role role, @Param("userId") final Long userId);
}
