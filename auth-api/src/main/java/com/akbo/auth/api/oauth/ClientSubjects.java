package com.akbo.auth.api.oauth;

import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;

import java.util.Locale;
import java.util.function.Supplier;

/**
 * What a client's tokens carry as {@code sub} for an account, kept in its client settings.
 *
 * <p>{@link SubjectType#OPAQUE} issues the account's immutable opaque subject, {@link
 * SubjectType#USERNAME} its username. Access tokens, ID tokens and userinfo of one client use the
 * same type, and access and ID tokens of every client also carry the username as {@value
 * #PREFERRED_USERNAME}, so a client can move its data to the opaque subject before it switches.
 *
 * <p>The setting holds the type's lower-case name so it survives the JDBC client repository's JSON
 * serialisation unchanged. A registration without the setting, made before subject types existed
 * and not provisioned from configuration since, keeps the username subject its tokens always had.
 */
public final class ClientSubjects {

    /** Client setting name. */
    public static final String SETTING = "settings.client.subject-type";

    /** Claim of access and ID tokens that carries the username, whatever the subject type. */
    public static final String PREFERRED_USERNAME = "preferred_username";

    /** The value a client's tokens carry as {@code sub}. */
    public enum SubjectType {
        /** The account's immutable opaque subject (a random UUID). */
        OPAQUE,
        /** The account's username, as tokens carried before opaque subjects existed. */
        USERNAME;

        /** The configuration and setting value: {@code opaque} or {@code username}. */
        public String value() {
            return name().toLowerCase(Locale.ROOT);
        }

        /** The type named by {@code value}, ignoring case and surrounding whitespace. */
        public static SubjectType fromValue(final String value) {
            for (final SubjectType type : values()) {
                if (type.value().equalsIgnoreCase(value.trim())) {
                    return type;
                }
            }
            throw new IllegalArgumentException("Unknown subject type '" + value + "'");
        }
    }

    private ClientSubjects() {}

    /** The client's subject type; {@link SubjectType#USERNAME} for a registration without one. */
    public static SubjectType of(final RegisteredClient registeredClient) {
        final Object value = registeredClient.getClientSettings().getSetting(SETTING);
        if (value instanceof String text && !text.isBlank()) {
            return SubjectType.fromValue(text);
        }
        return SubjectType.USERNAME;
    }

    /** Stores the subject type in the settings. */
    public static ClientSettings.Builder apply(
            final ClientSettings.Builder settings, final SubjectType subjectType) {
        return settings.setting(SETTING, subjectType.value());
    }

    /**
     * The {@code sub} the client's tokens carry for the account {@code username}. {@code
     * opaqueSubject} reads the account's opaque subject; it is called only for an opaque client.
     *
     * @throws IllegalStateException when an opaque client's account has no subject
     */
    public static String subject(
            final RegisteredClient registeredClient,
            final String username,
            final Supplier<String> opaqueSubject) {
        if (of(registeredClient) == SubjectType.USERNAME) {
            return username;
        }
        final String subject = opaqueSubject.get();
        if (subject == null || subject.isBlank()) {
            throw new IllegalStateException("The account has no subject");
        }
        return subject;
    }
}
