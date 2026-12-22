package com.akbo.auth.api.oauth;

import com.akbo.auth.dao.repository.UserRepository;
import org.springframework.core.convert.converter.Converter;
import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.InvalidBearerTokenException;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;

/**
 * Authenticates a bearer token of this service's own API under the account's current username, the
 * name the API's endpoints look accounts up by, whatever subject type the token was issued with.
 *
 * <ul>
 *   <li>A token whose {@code sub} differs from its {@code preferred_username} carries an opaque
 *       subject. Its account is found by that immutable subject, never by the username claim, and
 *       the authentication is named after the account's username as stored now. A subject that
 *       matches no account is an invalid token.
 *   <li>Any other token is named after its {@code sub} as before: a username subject (equal to
 *       {@code preferred_username}), a token issued before {@code preferred_username} existed, or a
 *       client-credentials token, whose subject is the client id.
 * </ul>
 *
 * <p>Authorities come from {@code delegate} unchanged.
 */
public final class AccountJwtAuthenticationConverter
        implements Converter<Jwt, AbstractAuthenticationToken> {

    private final Converter<Jwt, ? extends AbstractAuthenticationToken> delegate;
    private final UserRepository userRepository;

    public AccountJwtAuthenticationConverter(
            final Converter<Jwt, ? extends AbstractAuthenticationToken> delegate,
            final UserRepository userRepository) {
        this.delegate = delegate;
        this.userRepository = userRepository;
    }

    @Override
    public AbstractAuthenticationToken convert(final Jwt jwt) {
        final AbstractAuthenticationToken authentication = delegate.convert(jwt);
        return new JwtAuthenticationToken(
                jwt,
                authentication == null ? null : authentication.getAuthorities(),
                principalName(jwt));
    }

    private String principalName(final Jwt jwt) {
        final String subject = jwt.getSubject();
        final String username = jwt.getClaimAsString(ClientSubjects.PREFERRED_USERNAME);
        if (subject == null || username == null || username.equals(subject)) {
            return subject;
        }
        return userRepository
                .findUsernameBySubject(subject)
                .orElseThrow(
                        () ->
                                new InvalidBearerTokenException(
                                        "The token's account does not exist"));
    }
}
