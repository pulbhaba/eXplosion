package com.akbo.auth.api.service.impl;

import com.akbo.auth.api.config.SocialLinkingProperties;
import com.akbo.auth.api.config.SocialLinkingProperties.LinkingPolicy;
import com.akbo.auth.api.config.SocialLoginProperties;
import com.akbo.auth.dao.entity.FederatedIdentity;
import com.akbo.auth.dao.entity.User;
import com.akbo.auth.dao.entity.UserRole;
import com.akbo.auth.dao.repository.FederatedIdentityRepository;
import com.akbo.auth.dao.repository.UserRepository;
import com.akbo.auth.dao.repository.UserRoleRepository;
import com.akbo.auth.dto.Role;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.client.oidc.userinfo.OidcUserRequest;
import org.springframework.security.oauth2.client.oidc.userinfo.OidcUserService;
import org.springframework.security.oauth2.client.userinfo.DefaultOAuth2UserService;
import org.springframework.security.oauth2.client.userinfo.OAuth2UserRequest;
import org.springframework.security.oauth2.client.userinfo.OAuth2UserService;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.oidc.OidcUserInfo;
import org.springframework.security.oauth2.core.oidc.user.DefaultOidcUser;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.security.oauth2.core.user.DefaultOAuth2User;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.Clock;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

/**
 * Maps a social login (OAuth 2.0 or OpenID Connect) to a local account.
 *
 * <ol>
 *   <li>An identity (provider registration id and the provider's subject) that is already linked
 *       signs in to its account.
 *   <li>Otherwise the identity is compared with the existing accounts: an account whose email
 *       address is the provider's address, or whose username is the name a new account would get,
 *       ignoring case. When there is such an account, the identity is linked to it only if {@code
 *       app.auth.social.linking-policy} allows it; otherwise the sign-in is refused and grants no
 *       access to that account.
 *   <li>With no matching account, a new account is created (role {@code ROLE_USER}) and linked. Its
 *       email address starts verified when the provider asserts it is verified.
 * </ol>
 *
 * <p>A provider asserts a verified address only through an {@code email_verified} claim of {@code
 * true}, and only providers trusted for it count ({@link
 * SocialLoginProperties#trustsEmailVerified}: Google by default). GitHub's and Facebook's addresses
 * are treated as unverified: this service does not read GitHub's emails API, and Facebook does not
 * document that its addresses are verified.
 */
@Slf4j
@Service
@ConditionalOnProperty(name = "app.auth.social-login.enabled", havingValue = "true")
public class FederatedIdentityOAuth2UserService
        implements OAuth2UserService<OAuth2UserRequest, OAuth2User> {

    /** Attribute of the social-login principal that holds the local account's username. */
    public static final String ACCOUNT_USERNAME_ATTRIBUTE = "account_username";

    /** OAuth2 error code of a sign-in refused by the linking policy. */
    public static final String LINK_REFUSED = "account_link_refused";

    private static final String EMAIL_VERIFIED = "email_verified";

    private final UserRepository userRepository;
    private final UserRoleRepository userRoleRepository;
    private final FederatedIdentityRepository federatedIdentityRepository;
    private final SocialLoginProperties socialLoginProperties;
    private final SocialLinkingProperties linkingProperties;
    private final TransactionTemplate transactionTemplate;
    private final Clock clock;
    private final OAuth2UserService<OAuth2UserRequest, OAuth2User> delegate =
            new DefaultOAuth2UserService();
    private final OAuth2UserService<OidcUserRequest, OidcUser> oidcDelegate = new OidcUserService();

    public FederatedIdentityOAuth2UserService(
            final UserRepository userRepository,
            final UserRoleRepository userRoleRepository,
            final FederatedIdentityRepository federatedIdentityRepository,
            final SocialLoginProperties socialLoginProperties,
            final SocialLinkingProperties linkingProperties,
            final PlatformTransactionManager transactionManager,
            final Clock clock) {
        this.userRepository = userRepository;
        this.userRoleRepository = userRoleRepository;
        this.federatedIdentityRepository = federatedIdentityRepository;
        this.socialLoginProperties = socialLoginProperties;
        this.linkingProperties = linkingProperties;
        this.transactionTemplate = new TransactionTemplate(transactionManager);
        this.clock = clock;
    }

    /** OAuth 2.0 providers (GitHub, Facebook): the provider's user-info response. */
    @Override
    public OAuth2User loadUser(final OAuth2UserRequest userRequest)
            throws OAuth2AuthenticationException {
        final String registrationId = userRequest.getClientRegistration().getRegistrationId();
        requireEnabled(registrationId);
        final OAuth2User providerUser = delegate.loadUser(userRequest);
        return sessionPrincipal(signIn(registrationId, providerUser), providerUser.getAttributes());
    }

    /**
     * OpenID Connect providers (Google, Microsoft): the ID token and user-info claims. Registered
     * as the OIDC user service of the social login, so these providers reach local accounts too.
     */
    public OidcUser loadOidcUser(final OidcUserRequest userRequest)
            throws OAuth2AuthenticationException {
        final String registrationId = userRequest.getClientRegistration().getRegistrationId();
        requireEnabled(registrationId);
        final OidcUser providerUser = oidcDelegate.loadUser(userRequest);
        return oidcSessionPrincipal(signIn(registrationId, providerUser), providerUser);
    }

    /**
     * The local account for {@code providerUser} of the provider registered as {@code
     * registrationId}: its linked account, an existing account the linking policy lets it link to,
     * or a new account.
     *
     * @throws OAuth2AuthenticationException with {@link #LINK_REFUSED} when the identity matches an
     *     existing account it may not be linked to
     */
    public User signIn(final String registrationId, final OAuth2User providerUser) {
        return transactionTemplate.execute(status -> resolveAccount(registrationId, providerUser));
    }

    private User resolveAccount(final String registrationId, final OAuth2User providerUser) {
        final String providerSubject = providerUser.getName();
        final Optional<FederatedIdentity> link =
                federatedIdentityRepository.findByProviderAndProviderSubject(
                        registrationId, providerSubject);
        if (link.isPresent()) {
            final Optional<User> linked = userRepository.findById(link.get().getUserId());
            if (linked.isPresent()) {
                return linked.get();
            }
            // The account is gone (the database removes links with their account)
            federatedIdentityRepository.delete(link.get());
        }

        final String email = text(providerUser.getAttribute("email"));
        final boolean providerVerified =
                email != null
                        && socialLoginProperties.trustsEmailVerified(registrationId)
                        && isTrue(providerUser.getAttribute(EMAIL_VERIFIED));
        final String username = newAccountName(providerUser, email, providerSubject);

        final Map<Long, User> matches = new LinkedHashMap<>();
        if (email != null) {
            userRepository
                    .findByEmailAddressIgnoreCase(email)
                    .forEach(user -> matches.put(user.getId(), user));
        }
        userRepository
                .findByUsernameIgnoreCase(username)
                .forEach(user -> matches.put(user.getId(), user));

        final User account;
        if (matches.isEmpty()) {
            account = createAccount(providerUser, username, email, providerVerified);
        } else if (matches.size() == 1
                && mayLink(matches.values().iterator().next(), email, providerVerified)) {
            account = matches.values().iterator().next();
            log.info(
                    "Social login: provider={} account={} action=link policy={}",
                    registrationId,
                    account.getUsername(),
                    linkingProperties.getLinkingPolicy());
        } else {
            log.info(
                    "Social login: provider={} action=link-refused policy={} matches={}"
                            + " providerEmailVerified={}",
                    registrationId,
                    linkingProperties.getLinkingPolicy(),
                    matches.size(),
                    providerVerified);
            throw new OAuth2AuthenticationException(
                    new OAuth2Error(
                            LINK_REFUSED,
                            "This sign-in matches an existing account that it cannot be linked to"
                                    + " automatically. Sign in to that account with its password.",
                            null));
        }
        federatedIdentityRepository.save(
                new FederatedIdentity(
                        account.getId(), registrationId, providerSubject, clock.instant()));
        return account;
    }

    /**
     * Whether the linking policy lets an unlinked identity reach {@code account}. Every policy that
     * links requires the provider to assert the address is verified and the account to have that
     * address; {@code verified-email} also requires the account to have verified it here.
     */
    private boolean mayLink(
            final User account, final String email, final boolean providerVerified) {
        final LinkingPolicy policy = linkingProperties.getLinkingPolicy();
        if (policy == LinkingPolicy.NEVER || !providerVerified) {
            return false;
        }
        if (account.getEmailAddress() == null
                || !account.getEmailAddress().equalsIgnoreCase(email)) {
            return false;
        }
        return policy == LinkingPolicy.VERIFIED_PROVIDER_EMAIL || account.isEmailVerified();
    }

    private User createAccount(
            final OAuth2User providerUser,
            final String username,
            final String email,
            final boolean providerVerified) {
        final User newUser = new User();
        newUser.setUsername(username);
        newUser.setEmailAddress(email);
        // A provider-verified address counts as verified here too
        newUser.setEmailVerified(providerVerified);
        newUser.setPassword("{noop}" + UUID.randomUUID());
        newUser.setEnabled(true);
        newUser.setFirstName(providerUser.getAttribute("given_name"));
        newUser.setLastName(providerUser.getAttribute("family_name"));
        if (newUser.getFirstName() == null) {
            newUser.setFirstName(providerUser.getAttribute("name"));
        }
        final UserRole userRole =
                userRoleRepository
                        .findById(Role.ROLE_USER)
                        .orElseGet(() -> userRoleRepository.save(new UserRole(Role.ROLE_USER)));
        final Set<UserRole> authorities = new HashSet<>();
        authorities.add(userRole);
        newUser.setAuthorities(authorities);
        return userRepository.save(newUser);
    }

    private void requireEnabled(final String registrationId) {
        if (!socialLoginProperties.isEnabled()) {
            throw new OAuth2AuthenticationException("Social login is disabled");
        }
        final SocialLoginProperties.ProviderProperties providerProperties =
                socialLoginProperties.getProviders().get(registrationId);
        if (providerProperties != null && !providerProperties.isEnabled()) {
            throw new OAuth2AuthenticationException(
                    "Social login provider " + registrationId + " is disabled");
        }
    }

    /** The username of a new account: the provider's address, preferred username or subject. */
    private static String newAccountName(
            final OAuth2User providerUser, final String email, final String providerSubject) {
        if (email != null) {
            return email;
        }
        final String preferredUsername = text(providerUser.getAttribute("preferred_username"));
        return preferredUsername != null ? preferredUsername : providerSubject;
    }

    private static String text(final Object value) {
        return value instanceof String string && !string.isBlank() ? string : null;
    }

    private static boolean isTrue(final Object value) {
        return Boolean.TRUE.equals(value)
                || (value instanceof String string && "true".equalsIgnoreCase(string));
    }

    /**
     * The principal of the social login, kept in the HTTP session (stored in the database). A plain
     * {@link DefaultOAuth2User} named after the local account, with its roles and the provider's
     * attributes: unlike the account entity it serializes without the password hash or persistence
     * state, and stays readable when the entity class changes.
     */
    public static OAuth2User sessionPrincipal(
            final User account, final Map<String, Object> providerAttributes) {
        final Map<String, Object> attributes = new LinkedHashMap<>(providerAttributes);
        attributes.put(ACCOUNT_USERNAME_ATTRIBUTE, account.getUsername());
        return new DefaultOAuth2User(authorities(account), attributes, ACCOUNT_USERNAME_ATTRIBUTE);
    }

    /**
     * The principal of an OpenID Connect social login: a {@link DefaultOidcUser} with the
     * provider's ID token, named after the local account like {@link #sessionPrincipal}.
     */
    public static OidcUser oidcSessionPrincipal(final User account, final OidcUser providerUser) {
        final Map<String, Object> claims = new LinkedHashMap<>();
        if (providerUser.getUserInfo() != null) {
            claims.putAll(providerUser.getUserInfo().getClaims());
        }
        claims.put(ACCOUNT_USERNAME_ATTRIBUTE, account.getUsername());
        return new DefaultOidcUser(
                authorities(account),
                providerUser.getIdToken(),
                new OidcUserInfo(claims),
                ACCOUNT_USERNAME_ATTRIBUTE);
    }

    private static List<GrantedAuthority> authorities(final User account) {
        return account.getAuthorities() == null
                ? List.of()
                : account.getAuthorities().stream()
                        .map(authority -> new SimpleGrantedAuthority(authority.getAuthority()))
                        .collect(Collectors.toList());
    }
}
