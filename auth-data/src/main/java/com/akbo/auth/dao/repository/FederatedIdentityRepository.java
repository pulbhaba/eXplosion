package com.akbo.auth.dao.repository;

import com.akbo.auth.dao.entity.FederatedIdentity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;

public interface FederatedIdentityRepository extends JpaRepository<FederatedIdentity, Long> {

    Optional<FederatedIdentity> findByProviderAndProviderSubject(
            final String provider, final String providerSubject);

    List<FederatedIdentity> findByUserId(final Long userId);
}
