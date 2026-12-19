package com.akbo.auth.api.jose;

import com.akbo.auth.api.config.JwtSigningKeyProperties;
import com.nimbusds.jose.jwk.RSAKey;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Optional;

/**
 * Resolves the JWT signing keys from {@link JwtSigningKeyProperties}.
 *
 * <p>Order: inline {@code rsa-private-key}, else {@code rsa-private-key-file}; configuring both is
 * rejected. With neither, production refuses to start, and other environments load the key kept at
 * {@code generated-key-file}, generating and saving it (owner read/write only) on first start. Key
 * material is never logged.
 */
public class JwtSigningKeyLoader {

    private static final Logger LOG = LoggerFactory.getLogger(JwtSigningKeyLoader.class);

    private static final String INLINE = "app.auth.jwt.rsa-private-key (AUTH_JWT_RSA_PRIVATE_KEY)";
    private static final String FILE =
            "app.auth.jwt.rsa-private-key-file (AUTH_JWT_RSA_PRIVATE_KEY_FILE)";
    private static final String PREVIOUS_INLINE =
            "app.auth.jwt.previous-rsa-key (AUTH_JWT_PREVIOUS_RSA_KEY)";
    private static final String PREVIOUS_FILE =
            "app.auth.jwt.previous-rsa-key-file (AUTH_JWT_PREVIOUS_RSA_KEY_FILE)";

    private final JwtSigningKeyProperties properties;
    private final boolean production;

    /**
     * Creates a loader.
     *
     * @param properties key configuration
     * @param production whether the {@code prod} profile is active; generating a key is then
     *     refused
     */
    public JwtSigningKeyLoader(final JwtSigningKeyProperties properties, final boolean production) {
        this.properties = properties;
        this.production = production;
    }

    public JwtSigningKeys load() {
        final RSAKey current = loadCurrent();
        final Optional<RSAKey> previous = loadPrevious();
        if (previous.isPresent() && previous.get().getKeyID().equals(current.getKeyID())) {
            LOG.info("The previous JWT key is the current key; publishing it once");
            return new JwtSigningKeys(current, Optional.empty());
        }
        LOG.info(
                "JWT signing key kid={}{}",
                current.getKeyID(),
                previous.map(key -> ", previous kid=" + key.getKeyID()).orElse(""));
        return new JwtSigningKeys(current, previous);
    }

    private RSAKey loadCurrent() {
        final String inline = properties.getRsaPrivateKey();
        final String file = properties.getRsaPrivateKeyFile();
        if (hasText(inline) && hasText(file)) {
            throw new InvalidJwtSigningKeyException(
                    "Both " + INLINE + " and " + FILE + " are set; configure only one");
        }
        if (hasText(inline)) {
            return RsaPemKeys.parsePrivateKey(inline, INLINE);
        }
        if (hasText(file)) {
            final Path path = Path.of(file.trim());
            return RsaPemKeys.parsePrivateKey(read(path, FILE), FILE + " at " + path);
        }
        if (production) {
            throw new InvalidJwtSigningKeyException(
                    "No JWT signing key is configured. The prod profile requires "
                            + FILE
                            + " or "
                            + INLINE
                            + " to hold a PKCS#8 RSA private key, for example from `openssl"
                            + " genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out"
                            + " jwt-signing-key.pem`");
        }
        return loadOrGenerateLocalKey();
    }

    private Optional<RSAKey> loadPrevious() {
        final String inline = properties.getPreviousRsaKey();
        final String file = properties.getPreviousRsaKeyFile();
        if (hasText(inline) && hasText(file)) {
            throw new InvalidJwtSigningKeyException(
                    "Both "
                            + PREVIOUS_INLINE
                            + " and "
                            + PREVIOUS_FILE
                            + " are set; configure only one");
        }
        if (hasText(inline)) {
            return Optional.of(RsaPemKeys.parseVerificationKey(inline, PREVIOUS_INLINE));
        }
        if (hasText(file)) {
            final Path path = Path.of(file.trim());
            return Optional.of(
                    RsaPemKeys.parseVerificationKey(
                            read(path, PREVIOUS_FILE), PREVIOUS_FILE + " at " + path));
        }
        return Optional.empty();
    }

    private RSAKey loadOrGenerateLocalKey() {
        final String configured = properties.getGeneratedKeyFile();
        if (!hasText(configured)) {
            throw new InvalidJwtSigningKeyException(
                    "No JWT signing key is configured and app.auth.jwt.generated-key-file is"
                            + " empty; set "
                            + FILE
                            + " or "
                            + INLINE);
        }
        final Path path = Path.of(configured.trim()).toAbsolutePath().normalize();
        final String property = "app.auth.jwt.generated-key-file (AUTH_JWT_GENERATED_KEY_FILE)";
        if (Files.exists(path)) {
            final RSAKey key =
                    RsaPemKeys.parsePrivateKey(read(path, property), property + " at " + path);
            LOG.warn(
                    "No JWT signing key is configured; using the locally generated key at {}"
                            + " (kid={}). Configure AUTH_JWT_RSA_PRIVATE_KEY_FILE outside local"
                            + " development.",
                    path,
                    key.getKeyID());
            return key;
        }
        final RSAKey key = RsaPemKeys.generate();
        write(path, RsaPemKeys.toPkcs8Pem(key));
        LOG.warn(
                "No JWT signing key is configured; generated a new key and saved it to {}"
                        + " (kid={}). It is reused on later starts. Configure"
                        + " AUTH_JWT_RSA_PRIVATE_KEY_FILE outside local development.",
                path,
                key.getKeyID());
        return key;
    }

    private static String read(final Path path, final String property) {
        try {
            return Files.readString(path, StandardCharsets.US_ASCII);
        } catch (final IOException ex) {
            throw new InvalidJwtSigningKeyException(
                    "Cannot read the JWT RSA key file " + path + " set by " + property, ex);
        }
    }

    private static void write(final Path path, final String pem) {
        try {
            final Path directory = path.getParent();
            Files.createDirectories(directory);
            final Path temp;
            if (FileSystems.getDefault().supportedFileAttributeViews().contains("posix")) {
                temp =
                        Files.createTempFile(
                                directory,
                                ".jwt-signing-key",
                                ".tmp",
                                PosixFilePermissions.asFileAttribute(
                                        PosixFilePermissions.fromString("rw-------")));
            } else {
                temp = Files.createTempFile(directory, ".jwt-signing-key", ".tmp");
            }
            try {
                Files.writeString(temp, pem, StandardCharsets.US_ASCII);
                Files.move(temp, path, StandardCopyOption.ATOMIC_MOVE);
            } finally {
                Files.deleteIfExists(temp);
            }
        } catch (final IOException ex) {
            throw new InvalidJwtSigningKeyException(
                    "Cannot save the generated JWT signing key to "
                            + path
                            + "; make the directory writable or set app.auth.jwt.generated-key-file"
                            + " (AUTH_JWT_GENERATED_KEY_FILE)",
                    ex);
        }
    }

    private static boolean hasText(final String value) {
        return value != null && !value.isBlank();
    }
}
