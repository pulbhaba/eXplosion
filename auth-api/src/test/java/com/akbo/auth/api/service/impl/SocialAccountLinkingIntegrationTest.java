package com.akbo.auth.api.service.impl;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import com.akbo.auth.api.config.SocialLinkingProperties;
import com.akbo.auth.api.config.SocialLinkingProperties.LinkingPolicy;
import com.akbo.auth.api.config.SocialLoginProperties;
import com.akbo.auth.api.service.UserService;
import com.akbo.auth.dao.entity.FederatedIdentity;
import com.akbo.auth.dao.entity.User;
import com.akbo.auth.dao.repository.FederatedIdentityRepository;
import com.akbo.auth.dao.repository.UserRepository;
import com.akbo.auth.dto.Role;
import com.akbo.auth.dto.UserDto;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.oidc.OidcIdToken;
import org.springframework.security.oauth2.core.oidc.user.DefaultOidcUser;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.security.oauth2.core.user.DefaultOAuth2User;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.TestPropertySource;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/**
 * The social account linking policy ({@code app.auth.social.linking-policy}) and the provider's
 * email verification claim, against the real repositories. Each test signs in with a provider
 * identity as the OAuth2 login would after reading the provider's user info.
 */
@SpringBootTest(
        webEnvironment = SpringBootTest.WebEnvironment.MOCK,
        classes = com.akbo.auth.api.AuthApplication.class)
@TestPropertySource(
        locations = "classpath:application-test.properties",
        properties = {
            "app.auth.social-login.enabled=true",
            "spring.security.oauth2.client.registration.test-idp.client-id=albedo-test",
            "spring.security.oauth2.client.registration.test-idp.client-secret=idp-secret",
            "spring.security.oauth2.client.registration.test-idp.authorization-grant-type="
                    + "authorization_code",
            "spring.security.oauth2.client.registration.test-idp.redirect-uri="
                    + "{baseUrl}/login/oauth2/code/{registrationId}",
            "spring.security.oauth2.client.provider.test-idp.authorization-uri="
                    + "https://idp.example/authorize",
            "spring.security.oauth2.client.provider.test-idp.token-uri=https://idp.example/token",
            "spring.security.oauth2.client.provider.test-idp.user-info-uri="
                    + "https://idp.example/userinfo",
            "spring.security.oauth2.client.provider.test-idp.user-name-attribute=sub"
        })
@DirtiesContext
class SocialAccountLinkingIntegrationTest {

    private static final String PASSWORD = "AdminPassword1!";

    @Autowired FederatedIdentityOAuth2UserService service;
    @Autowired SocialLinkingProperties linkingProperties;
    @Autowired SocialLoginProperties socialLoginProperties;
    @Autowired UserService userService;
    @Autowired UserRepository userRepository;
    @Autowired FederatedIdentityRepository federatedIdentityRepository;

    @AfterEach
    void restoreDefaultPolicy() {
        linkingProperties.setLinkingPolicy(LinkingPolicy.VERIFIED_EMAIL);
    }

    @Test
    void defaultPolicy_isVerifiedEmail() {
        assertThat(linkingProperties.getLinkingPolicy()).isEqualTo(LinkingPolicy.VERIFIED_EMAIL);
    }

    // --- verified-email (default) ---

    @Test
    void verifiedEmail_linksWhenBothSidesVerifiedTheAddress() {
        String email = newAccount(true);
        OAuth2User google = google(email, true);

        User account = service.signIn("google", google);

        assertThat(account.getEmailAddress()).isEqualTo(email);
        assertLinked("google", google.getName(), account);
    }

    @Test
    void verifiedEmail_refusesAnAccountThatDidNotVerifyItsAddress() {
        String email = newAccount(false);

        assertRefused("google", google(email, true));
    }

    // --- never ---

    @Test
    void never_refusesEveryMatchingAccount() {
        linkingProperties.setLinkingPolicy(LinkingPolicy.NEVER);
        String email = newAccount(true);

        assertRefused("google", google(email, true));
    }

    @Test
    void never_stillCreatesAndSignsInNewAccounts() {
        linkingProperties.setLinkingPolicy(LinkingPolicy.NEVER);
        String email = "new-" + UUID.randomUUID() + "@example.com";
        OAuth2User google = google(email, true);

        User created = service.signIn("google", google);
        User again = service.signIn("google", google);

        assertThat(again.getId()).isEqualTo(created.getId());
        assertLinked("google", google.getName(), created);
    }

    // --- verified-provider-email ---

    @Test
    void verifiedProviderEmail_linksOnTheProvidersAssertionAlone() {
        linkingProperties.setLinkingPolicy(LinkingPolicy.VERIFIED_PROVIDER_EMAIL);
        String email = newAccount(false);
        OAuth2User google = google(email, true);

        User account = service.signIn("google", google);

        assertThat(account.getEmailAddress()).isEqualTo(email);
        assertLinked("google", google.getName(), account);
        // Linking does not verify the account's address
        assertThat(account.isEmailVerified()).isFalse();
    }

    // --- Account takeover: an unverified provider address never links ---

    @Test
    void unverifiedProviderEmail_neverLinks_underAnyPolicy() {
        for (LinkingPolicy policy : LinkingPolicy.values()) {
            linkingProperties.setLinkingPolicy(policy);
            String email = newAccount(true);

            // Google says the address is not verified
            assertRefused("google", google(email, false));
            // GitHub's claim is not trusted, whatever it says
            assertRefused("github", provider(email, true, null));
            // A provider without any verification claim
            assertRefused("facebook", provider(email, null, null));
        }
    }

    @Test
    void identityWithoutEmail_matchingAUsername_isRefused() {
        linkingProperties.setLinkingPolicy(LinkingPolicy.VERIFIED_PROVIDER_EMAIL);
        String email = newAccount(true);
        String username = email.substring(0, email.indexOf('@'));

        // Before #93 this signed in to the existing account named like preferred_username
        assertRefused("test-idp", provider(null, null, username));
    }

    @Test
    void providerEmailOfAnotherAccountsUsername_isRefused() {
        linkingProperties.setLinkingPolicy(LinkingPolicy.VERIFIED_PROVIDER_EMAIL);
        // An account named like the provider's address but registered with another address
        String providerEmail = "named-" + UUID.randomUUID() + "@example.com";
        UserDto account = new UserDto();
        account.setUsername("named-" + UUID.randomUUID().toString().substring(0, 8));
        account.setPassword(PASSWORD);
        account.setEmailAddress("other-" + providerEmail);
        account.setRoles(Set.of(Role.ROLE_USER));
        userService.createUser(account);
        User stored = userRepository.findByUsername(account.getUsername()).orElseThrow();
        // Legacy social account: the username is an address, here not the account's own
        stored.setUsername(providerEmail);
        userRepository.save(stored);

        assertRefused("google", google(providerEmail, true));
    }

    @Test
    void trustedCustomProvider_linksWithItsVerifiedClaim() {
        linkingProperties.setLinkingPolicy(LinkingPolicy.VERIFIED_PROVIDER_EMAIL);
        String email = newAccount(false);
        // test-idp is not trusted by default
        assertRefused("test-idp", provider(email, true, null));

        SocialLoginProperties.ProviderProperties trusted =
                new SocialLoginProperties.ProviderProperties();
        trusted.setTrustEmailVerified(true);
        socialLoginProperties.getProviders().put("test-idp", trusted);
        try {
            OAuth2User identity = provider(email, true, null);
            User account = service.signIn("test-idp", identity);
            assertThat(account.getEmailAddress()).isEqualTo(email);
            assertLinked("test-idp", identity.getName(), account);
        } finally {
            socialLoginProperties.getProviders().remove("test-idp");
        }
    }

    // --- New accounts ---

    @Test
    void newAccount_fromAVerifiedProviderAddress_startsVerified() {
        String email = "fresh-" + UUID.randomUUID() + "@example.com";

        User account = service.signIn("google", google(email, true));

        assertThat(account.getUsername()).isEqualTo(email);
        assertThat(account.getEmailAddress()).isEqualTo(email);
        assertThat(account.isEmailVerified()).isTrue();
        assertThat(account.getAuthorities())
                .extracting(authority -> authority.getAuthority())
                .containsExactly(Role.ROLE_USER);
    }

    @Test
    void newAccount_fromAnUnverifiedProviderAddress_startsUnverified() {
        String email = "fresh-" + UUID.randomUUID() + "@example.com";

        User account = service.signIn("github", provider(email, true, null));

        assertThat(account.getEmailAddress()).isEqualTo(email);
        assertThat(account.isEmailVerified()).isFalse();
    }

    @Test
    void linkedIdentity_keepsSigningIn_whateverThePolicyAndAddress() {
        String email = newAccount(true);
        OAuth2User google = google(email, true);
        User linked = service.signIn("google", google);

        linkingProperties.setLinkingPolicy(LinkingPolicy.NEVER);
        User account = userRepository.findById(linked.getId()).orElseThrow();
        account.setEmailAddress("changed-" + email);
        userRepository.save(account);

        // The same identity, now reporting its address as unverified
        Map<String, Object> attributes = new LinkedHashMap<>(google.getAttributes());
        attributes.put("email_verified", false);
        OAuth2User again =
                new DefaultOAuth2User(
                        List.of(new SimpleGrantedAuthority("OAUTH2_USER")), attributes, "sub");
        assertThat(service.signIn("google", again).getId()).isEqualTo(linked.getId());
    }

    @Test
    void oidcPrincipal_isNamedAfterTheAccount() {
        String email = "oidc-" + UUID.randomUUID() + "@example.com";
        User account = service.signIn("google", google(email, true));
        OidcIdToken idToken =
                new OidcIdToken(
                        "id-token",
                        Instant.now(),
                        Instant.now().plusSeconds(60),
                        Map.of("sub", "google-sub", "email", email, "email_verified", true));
        OidcUser provider =
                new DefaultOidcUser(List.of(new SimpleGrantedAuthority("OIDC_USER")), idToken);

        OidcUser principal =
                FederatedIdentityOAuth2UserService.oidcSessionPrincipal(account, provider);

        assertThat(principal.getName()).isEqualTo(email);
        assertThat(principal.getIdToken()).isSameAs(idToken);
        assertThat(principal.getAuthorities())
                .extracting(authority -> authority.getAuthority())
                .containsExactly(Role.ROLE_USER);
    }

    // --- Helpers ---

    private void assertRefused(final String registrationId, final OAuth2User providerUser) {
        assertThatThrownBy(() -> service.signIn(registrationId, providerUser))
                .isInstanceOf(OAuth2AuthenticationException.class)
                .satisfies(
                        ex ->
                                assertThat(
                                                ((OAuth2AuthenticationException) ex)
                                                        .getError()
                                                        .getErrorCode())
                                        .isEqualTo(
                                                FederatedIdentityOAuth2UserService.LINK_REFUSED));
        assertThat(
                        federatedIdentityRepository.findByProviderAndProviderSubject(
                                registrationId, providerUser.getName()))
                .isEmpty();
    }

    private void assertLinked(
            final String registrationId, final String providerSubject, final User account) {
        FederatedIdentity link =
                federatedIdentityRepository
                        .findByProviderAndProviderSubject(registrationId, providerSubject)
                        .orElseThrow();
        assertThat(link.getUserId()).isEqualTo(account.getId());
    }

    /** A local account with a password and an address; returns the address. */
    private String newAccount(final boolean emailVerified) {
        String username = "local-" + UUID.randomUUID().toString().substring(0, 8);
        UserDto account = new UserDto();
        account.setUsername(username);
        account.setPassword(PASSWORD);
        account.setEmailAddress(username + "@example.com");
        account.setRoles(Set.of(Role.ROLE_USER));
        userService.createUser(account);
        if (emailVerified) {
            User stored = userRepository.findByUsername(username).orElseThrow();
            stored.setEmailVerified(true);
            userRepository.save(stored);
        }
        return username + "@example.com";
    }

    private static OAuth2User google(final String email, final boolean emailVerified) {
        return provider(email, emailVerified, null);
    }

    private static OAuth2User provider(
            final String email, final Object emailVerified, final String preferredUsername) {
        Map<String, Object> attributes = new LinkedHashMap<>();
        attributes.put("sub", "subject-" + UUID.randomUUID());
        if (email != null) {
            attributes.put("email", email);
        }
        if (emailVerified != null) {
            attributes.put("email_verified", emailVerified);
        }
        if (preferredUsername != null) {
            attributes.put("preferred_username", preferredUsername);
        }
        return new DefaultOAuth2User(
                List.of(new SimpleGrantedAuthority("OAUTH2_USER")), attributes, "sub");
    }
}
