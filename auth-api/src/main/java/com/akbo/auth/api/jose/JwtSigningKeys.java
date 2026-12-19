package com.akbo.auth.api.jose;

import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/**
 * Holds the key that signs new tokens and, during a rotation, the previous key whose tokens are
 * still accepted.
 *
 * @param current signing key (private and public part)
 * @param previous public key of the previous signing key, if one is configured
 */
public record JwtSigningKeys(RSAKey current, Optional<RSAKey> previous) {

    /** Key set used to sign: the current key only. */
    public JWKSet signingKeySet() {
        return new JWKSet(current);
    }

    /**
     * Key set used to verify and published at the JWKS endpoint: the public parts of the current
     * and the previous key. It never holds private key material.
     */
    public JWKSet verificationKeySet() {
        final List<JWK> keys = new ArrayList<>();
        keys.add(current.toPublicJWK());
        previous.map(RSAKey::toPublicJWK).ifPresent(keys::add);
        return new JWKSet(keys);
    }
}
