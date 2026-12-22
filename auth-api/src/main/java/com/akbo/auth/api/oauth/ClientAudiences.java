package com.akbo.auth.api.oauth;

import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * The audiences ({@code aud}) of a client's access tokens, kept in its client settings.
 *
 * <p>The setting holds a comma-separated string so it survives the JDBC client repository's JSON
 * serialisation unchanged. A client without the setting, such as a registration made before clients
 * were configured, gets its own client id, which is also the framework default.
 */
public final class ClientAudiences {

    /** Client setting name. */
    public static final String SETTING = "settings.client.audiences";

    private ClientAudiences() {}

    /** The audiences of the client's access tokens; never empty. */
    public static List<String> of(final RegisteredClient registeredClient) {
        final Object value = registeredClient.getClientSettings().getSetting(SETTING);
        if (value instanceof String text) {
            final List<String> audiences =
                    Arrays.stream(text.split(","))
                            .map(String::trim)
                            .filter(audience -> !audience.isEmpty())
                            .toList();
            if (!audiences.isEmpty()) {
                return new ArrayList<>(audiences);
            }
        }
        // A mutable list: the persisted claims are deserialised with a restricted allowlist
        final List<String> audiences = new ArrayList<>();
        audiences.add(registeredClient.getClientId());
        return audiences;
    }

    /** Stores the audiences in the settings; an empty list stores nothing. */
    public static ClientSettings.Builder apply(
            final ClientSettings.Builder settings, final List<String> audiences) {
        if (audiences != null && !audiences.isEmpty()) {
            settings.setting(SETTING, String.join(",", audiences));
        }
        return settings;
    }
}
