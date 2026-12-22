package com.akbo.auth.api.service.impl;

import com.akbo.auth.api.config.SocialLoginProperties;
import com.akbo.auth.dao.entity.User;
import com.akbo.auth.dao.entity.UserRole;
import com.akbo.auth.dao.repository.UserRepository;
import com.akbo.auth.dao.repository.UserRoleRepository;
import com.akbo.auth.dto.Role;
import lombok.RequiredArgsConstructor;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.client.userinfo.DefaultOAuth2UserService;
import org.springframework.security.oauth2.client.userinfo.OAuth2UserRequest;
import org.springframework.security.oauth2.client.userinfo.OAuth2UserService;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.user.DefaultOAuth2User;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

@Service
@RequiredArgsConstructor
@ConditionalOnProperty(name = "app.auth.social-login.enabled", havingValue = "true")
public class FederatedIdentityOAuth2UserService
        implements OAuth2UserService<OAuth2UserRequest, OAuth2User> {

    /** Attribute of the social-login principal that holds the local account's username. */
    public static final String ACCOUNT_USERNAME_ATTRIBUTE = "account_username";

    private final UserRepository userRepository;
    private final UserRoleRepository userRoleRepository;
    private final SocialLoginProperties socialLoginProperties;
    private final DefaultOAuth2UserService delegate = new DefaultOAuth2UserService();

    @Override
    @Transactional
    public OAuth2User loadUser(OAuth2UserRequest userRequest) throws OAuth2AuthenticationException {
        String registrationId = userRequest.getClientRegistration().getRegistrationId();

        if (!socialLoginProperties.isEnabled()) {
            throw new OAuth2AuthenticationException("Social login is disabled");
        }

        SocialLoginProperties.ProviderProperties providerProperties =
                socialLoginProperties.getProviders().get(registrationId);
        if (providerProperties != null && !providerProperties.isEnabled()) {
            throw new OAuth2AuthenticationException(
                    "Social login provider " + registrationId + " is disabled");
        }

        OAuth2User oAuth2User = delegate.loadUser(userRequest);

        String email = oAuth2User.getAttribute("email");
        if (email == null) {
            email = oAuth2User.getAttribute("preferred_username");
        }
        if (email == null) {
            email = oAuth2User.getName();
        }

        Optional<User> userOptional = userRepository.findByUsername(email);

        if (userOptional.isPresent()) {
            return sessionPrincipal(userOptional.get(), oAuth2User.getAttributes());
        } else {
            User newUser = new User();
            newUser.setUsername(email);
            newUser.setEmailAddress(email);
            newUser.setPassword("{noop}" + UUID.randomUUID().toString());
            newUser.setEnabled(true);

            newUser.setFirstName(oAuth2User.getAttribute("given_name"));
            newUser.setLastName(oAuth2User.getAttribute("family_name"));

            if (newUser.getFirstName() == null) {
                newUser.setFirstName(oAuth2User.getAttribute("name"));
            }

            UserRole userRole =
                    userRoleRepository
                            .findById(Role.ROLE_USER)
                            .orElseGet(() -> userRoleRepository.save(new UserRole(Role.ROLE_USER)));

            Set<UserRole> authorities = new HashSet<>();
            authorities.add(userRole);
            newUser.setAuthorities(authorities);

            User savedUser = userRepository.save(newUser);
            return sessionPrincipal(savedUser, oAuth2User.getAttributes());
        }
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
        final List<GrantedAuthority> authorities =
                account.getAuthorities() == null
                        ? List.of()
                        : account.getAuthorities().stream()
                                .map(
                                        authority ->
                                                new SimpleGrantedAuthority(
                                                        authority.getAuthority()))
                                .collect(Collectors.toList());
        return new DefaultOAuth2User(authorities, attributes, ACCOUNT_USERNAME_ATTRIBUTE);
    }
}
