package com.akbo.auth.api.config;

import com.akbo.auth.api.oauth.ClientSubjects.SubjectType;
import lombok.Getter;
import lombok.Setter;
import org.springframework.boot.context.properties.ConfigurationProperties;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

/**
 * OAuth clients registered from configuration, bound from {@code app.auth.clients[<i>].*}.
 *
 * <p>The list is empty by default: without configured clients (for example without the Albedo
 * overlay from the albedo-auth repository) no client is registered. {@code access-token-ttl} and
 * {@code refresh-token-ttl} are the global lifetimes that a client without its own lifetimes
 * inherits.
 */
@Getter
@Setter
@ConfigurationProperties(prefix = "app.auth")
public class AuthClientsProperties {

    /** Access token lifetime of clients that set none. */
    private Duration accessTokenTtl = Duration.ofHours(1);

    /** Refresh token lifetime of clients that set none. */
    private Duration refreshTokenTtl = Duration.ofHours(12);

    /** The configured clients, provisioned at startup. */
    private List<Client> clients = new ArrayList<>();

    /** How a client authenticates at the token endpoint. */
    public enum ClientType {
        /**
         * Authenticates with a secret ({@code client_secret_basic} or {@code client_secret_post}).
         */
        CONFIDENTIAL,
        /** Has no secret ({@code none}); sends only its client id. */
        PUBLIC
    }

    /** One configured client. */
    @Getter
    @Setter
    public static class Client {

        /** The client id; also the registration id of a client created from configuration. */
        private String clientId;

        /** {@code confidential} (default) or {@code public}. */
        private ClientType type = ClientType.CONFIDENTIAL;

        /** Raw secret of a confidential client; must be empty for a public client. */
        private String secret;

        /**
         * Grant types: {@code authorization_code}, {@code refresh_token}, {@code
         * client_credentials} and {@code password}. Public clients may use only the first two.
         */
        private List<String> grantTypes = new ArrayList<>();

        private List<String> redirectUris = new ArrayList<>();

        private List<String> postLogoutRedirectUris = new ArrayList<>();

        private List<String> scopes = new ArrayList<>();

        /** The {@code aud} of the client's access tokens; empty means the client id alone. */
        private List<String> audiences = new ArrayList<>();

        /**
         * The {@code sub} of the client's tokens: {@code opaque} (default), the account's immutable
         * opaque subject, or {@code username}, the username as before opaque subjects existed.
         */
        private SubjectType subjectType = SubjectType.OPAQUE;

        /** Whether PKCE is required; unset means required for public and not for confidential. */
        private Boolean requirePkce;

        private boolean requireConsent;

        /** Unset means the global {@code app.auth.access-token-ttl}. */
        private Duration accessTokenTtl;

        /** Unset means the global {@code app.auth.refresh-token-ttl}. */
        private Duration refreshTokenTtl;
    }
}
