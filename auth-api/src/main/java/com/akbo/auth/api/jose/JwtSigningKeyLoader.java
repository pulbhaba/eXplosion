package com.akbo.auth.api.jose;

import com.akbo.auth.api.config.JwtSigningKeyProperties;
import com.nimbusds.jose.jwk.RSAKey;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.FileStore;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclEntryPermission;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.EnumSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;

/**
 * Resolves the JWT signing keys from {@link JwtSigningKeyProperties}.
 *
 * <p>Order: inline {@code rsa-private-key}, else {@code rsa-private-key-file}; configuring both is
 * rejected. With neither, startup fails unless {@code generate-if-missing} is set outside the
 * {@code prod} profile; the key kept at {@code generated-key-file} is then loaded, or generated and
 * saved (owner only) on first start. Key material is never logged.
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

    private static final String GENERATE =
            "app.auth.jwt.generate-if-missing (AUTH_JWT_GENERATE_IF_MISSING)";
    private static final String GENERATED_FILE =
            "app.auth.jwt.generated-key-file (AUTH_JWT_GENERATED_KEY_FILE)";
    private static final String TEMP_PREFIX = ".jwt-signing-key";
    private static final String TEMP_SUFFIX = ".tmp";
    private static final Set<PosixFilePermission> GROUP_OR_OTHER =
            EnumSet.of(
                    PosixFilePermission.GROUP_READ,
                    PosixFilePermission.GROUP_WRITE,
                    PosixFilePermission.GROUP_EXECUTE,
                    PosixFilePermission.OTHERS_READ,
                    PosixFilePermission.OTHERS_WRITE,
                    PosixFilePermission.OTHERS_EXECUTE);

    private final JwtSigningKeyProperties properties;
    private final boolean production;

    /**
     * Creates a loader.
     *
     * @param properties key configuration
     * @param production whether the {@code prod} profile is active; generating a key is then
     *     refused even when {@code generate-if-missing} is set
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
        if (production || !properties.isGenerateIfMissing()) {
            throw new InvalidJwtSigningKeyException(
                    "No JWT signing key is configured. Set "
                            + FILE
                            + " or "
                            + INLINE
                            + " to a PKCS#8 RSA private key, for example from `openssl genpkey"
                            + " -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out"
                            + " jwt-signing-key.pem`. Local development can instead set "
                            + GENERATE
                            + "=true (never honoured in the prod profile)");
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
        if (Files.exists(path)) {
            return loadGeneratedKey(path);
        }
        final RSAKey key = RsaPemKeys.generate();
        if (!publish(path, RsaPemKeys.toPkcs8Pem(key))) {
            // Another instance saved its key first; use that one so both publish the same JWKS
            return loadGeneratedKey(path);
        }
        LOG.warn(
                "No JWT signing key is configured; generated a new key and saved it to {}"
                        + " (kid={}). It is reused on later starts. Configure"
                        + " AUTH_JWT_RSA_PRIVATE_KEY_FILE outside local development.",
                path,
                key.getKeyID());
        return key;
    }

    private static RSAKey loadGeneratedKey(final Path path) {
        final RSAKey key =
                RsaPemKeys.parsePrivateKey(
                        read(path, GENERATED_FILE), GENERATED_FILE + " at " + path);
        warnIfAccessibleToOthers(path);
        LOG.warn(
                "No JWT signing key is configured; using the locally generated key at {}"
                        + " (kid={}). Configure AUTH_JWT_RSA_PRIVATE_KEY_FILE outside local"
                        + " development.",
                path,
                key.getKeyID());
        return key;
    }

    private static void warnIfAccessibleToOthers(final Path path) {
        try {
            if (!Files.getFileStore(path).supportsFileAttributeView(PosixFileAttributeView.class)) {
                return;
            }
            final Set<PosixFilePermission> permissions = Files.getPosixFilePermissions(path);
            permissions.retainAll(GROUP_OR_OTHER);
            if (!permissions.isEmpty()) {
                LOG.warn(
                        "The JWT signing key file {} is accessible by group or others ({});"
                                + " restrict it with `chmod 600`",
                        path,
                        PosixFilePermissions.toString(Files.getPosixFilePermissions(path)));
            }
        } catch (final IOException ex) {
            LOG.warn("Cannot check the permissions of the JWT signing key file {}", path);
        }
    }

    private static String read(final Path path, final String property) {
        try {
            return Files.readString(path, StandardCharsets.US_ASCII);
        } catch (final IOException ex) {
            throw new InvalidJwtSigningKeyException(
                    "Cannot read the JWT RSA key file " + path + " set by " + property, ex);
        }
    }

    /**
     * Writes the key to a private temporary file, flushes it to disk and links it into place
     * without replacing anything.
     *
     * @return {@code false} if the target already exists (another instance won the race)
     */
    private static boolean publish(final Path path, final String pem) {
        try {
            final Path directory = path.getParent();
            Files.createDirectories(directory);
            final Path temp = createPrivateTempFile(directory);
            try {
                try (FileChannel channel = FileChannel.open(temp, StandardOpenOption.WRITE)) {
                    final ByteBuffer buffer =
                            ByteBuffer.wrap(pem.getBytes(StandardCharsets.US_ASCII));
                    while (buffer.hasRemaining()) {
                        channel.write(buffer);
                    }
                    channel.force(true);
                }
                try {
                    linkWithoutReplacing(temp, path);
                } catch (final FileAlreadyExistsException ex) {
                    return false;
                }
                syncDirectory(directory);
                return true;
            } finally {
                Files.deleteIfExists(temp);
            }
        } catch (final IOException ex) {
            throw new InvalidJwtSigningKeyException(
                    "Cannot save the generated JWT signing key to "
                            + path
                            + "; make the directory writable or set "
                            + GENERATED_FILE,
                    ex);
        }
    }

    private static Path createPrivateTempFile(final Path directory) throws IOException {
        final FileStore store = Files.getFileStore(directory);
        if (store.supportsFileAttributeView(PosixFileAttributeView.class)) {
            return Files.createTempFile(
                    directory,
                    TEMP_PREFIX,
                    TEMP_SUFFIX,
                    PosixFilePermissions.asFileAttribute(
                            PosixFilePermissions.fromString("rw-------")));
        }
        final Path temp = Files.createTempFile(directory, TEMP_PREFIX, TEMP_SUFFIX);
        final AclFileAttributeView acl =
                Files.getFileAttributeView(temp, AclFileAttributeView.class);
        if (acl != null) {
            acl.setAcl(
                    List.of(
                            AclEntry.newBuilder()
                                    .setType(AclEntryType.ALLOW)
                                    .setPrincipal(Files.getOwner(temp))
                                    .setPermissions(EnumSet.allOf(AclEntryPermission.class))
                                    .build()));
        } else {
            LOG.warn(
                    "The file system of {} supports neither POSIX permissions nor ACLs; the"
                            + " generated JWT signing key file keeps its default permissions",
                    directory);
        }
        return temp;
    }

    private static void linkWithoutReplacing(final Path temp, final Path path) throws IOException {
        try {
            Files.createLink(path, temp);
        } catch (final UnsupportedOperationException ex) {
            // No hard links: a move without REPLACE_EXISTING still refuses an existing target
            Files.move(temp, path);
        }
    }

    private static void syncDirectory(final Path directory) {
        try (FileChannel channel = FileChannel.open(directory, StandardOpenOption.READ)) {
            channel.force(true);
        } catch (final IOException | UnsupportedOperationException ex) {
            // Not every platform can open or sync a directory; the file itself is already synced
            LOG.debug("Cannot sync directory {}", directory);
        }
    }

    private static boolean hasText(final String value) {
        return value != null && !value.isBlank();
    }
}
