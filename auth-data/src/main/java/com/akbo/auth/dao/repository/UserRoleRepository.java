package com.akbo.auth.dao.repository;

import com.akbo.auth.dao.entity.UserRole;
import com.akbo.auth.dto.Role;
import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.Optional;

public interface UserRoleRepository extends JpaRepository<UserRole, Role> {

    /** Reads a role row under a write lock that is held until the transaction ends. */
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select r from UserRole r where r.role = :role")
    Optional<UserRole> findByRoleForUpdate(@Param("role") final Role role);
}
