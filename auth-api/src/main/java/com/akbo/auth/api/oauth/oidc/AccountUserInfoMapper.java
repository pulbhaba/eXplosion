package com.akbo.auth.api.oauth.oidc;

import com.akbo.auth.api.service.UserService;
import com.akbo.auth.dto.UserDto;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.oidc.OidcScopes;
import org.springframework.security.oauth2.core.oidc.OidcUserInfo;
import org.springframework.security.oauth2.core.oidc.StandardClaimNames;
import org.springframework.security.oauth2.server.authorization.oidc.authentication.OidcUserInfoAuthenticationContext;

import java.util.Set;
import java.util.function.Function;

/**
 * Builds the userinfo response from the account as it is stored now, limited to the scopes granted
 * with the access token.
 *
 * <ul>
 *   <li>Always: {@code sub}, the username (the same value as the tokens' {@code sub}).
 *   <li>{@code profile}: {@code name} (the display name, or the username when none is set, as in
 *       the access token's {@code name}), {@code preferred_username}, and {@code given_name} and
 *       {@code family_name} when set.
 *   <li>{@code email}: {@code email} and {@code email_verified} when the account has an address.
 *       Addresses are not verified yet, so {@code email_verified} is always {@code false}.
 * </ul>
 *
 * <p>An account that no longer exists or is disabled gets {@code invalid_token}.
 */
public final class AccountUserInfoMapper
        implements Function<OidcUserInfoAuthenticationContext, OidcUserInfo> {

    private final UserService userService;

    public AccountUserInfoMapper(final UserService userService) {
        this.userService = userService;
    }

    @Override
    public OidcUserInfo apply(final OidcUserInfoAuthenticationContext context) {
        final String username = context.getAuthorization().getPrincipalName();
        final UserDto account = currentAccount(username);
        final Set<String> scopes = context.getAccessToken().getScopes();

        final OidcUserInfo.Builder userInfo = OidcUserInfo.builder().subject(username);
        if (scopes.contains(OidcScopes.PROFILE)) {
            userInfo.name(displayNameOr(account, username)).preferredUsername(username);
            if (hasText(account.getFirstName())) {
                userInfo.givenName(account.getFirstName());
            }
            if (hasText(account.getLastName())) {
                userInfo.familyName(account.getLastName());
            }
        }
        if (scopes.contains(OidcScopes.EMAIL) && hasText(account.getEmailAddress())) {
            userInfo.email(account.getEmailAddress())
                    .claim(StandardClaimNames.EMAIL_VERIFIED, false);
        }
        return userInfo.build();
    }

    private UserDto currentAccount(final String username) {
        final UserDto account;
        try {
            account = userService.getUser(username);
        } catch (UsernameNotFoundException ex) {
            throw invalidToken();
        }
        if (account == null || Boolean.FALSE.equals(account.getEnabled())) {
            throw invalidToken();
        }
        return account;
    }

    private static String displayNameOr(final UserDto account, final String username) {
        return hasText(account.getDisplayName()) ? account.getDisplayName() : username;
    }

    private static boolean hasText(final String value) {
        return value != null && !value.isBlank();
    }

    private static OAuth2AuthenticationException invalidToken() {
        return new OAuth2AuthenticationException(new OAuth2Error(OAuth2ErrorCodes.INVALID_TOKEN));
    }
}
