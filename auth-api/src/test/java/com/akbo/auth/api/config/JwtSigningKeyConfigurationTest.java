package com.akbo.auth.api.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import com.akbo.auth.api.jose.InvalidJwtSigningKeyException;
import com.akbo.auth.api.jose.JwtSigningKeys;
import com.akbo.auth.api.jose.RsaPemKeys;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKMatcher;
import com.nimbusds.jose.jwk.JWKSelector;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.JWSVerificationKeySelector;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jwt.proc.DefaultJWTProcessor;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.context.ApplicationContext;
import org.springframework.security.oauth2.jwt.BadJwtException;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.time.Instant;
import java.util.Base64;
import java.util.List;

@ExtendWith(OutputCaptureExtension.class)
class JwtSigningKeyConfigurationTest {

    private static String pem;
    private static String otherPem;

    @TempDir Path tempDir;

    private static final String GENERATE = "app.auth.jwt.generate-if-missing=true";

    private final ApplicationContextRunner runner =
            new ApplicationContextRunner().withUserConfiguration(JwtSigningKeyConfiguration.class);

    @BeforeAll
    static void createKeys() throws Exception {
        pem = pkcs8Pem(newKeyPair());
        otherPem = pkcs8Pem(newKeyPair());
    }

    @Test
    void keyFromPemFile_givesStableKidAndJwksAcrossContexts() throws Exception {
        final Path keyFile = Files.writeString(tempDir.resolve("jwt.pem"), pem);
        final String fileProperty = "app.auth.jwt.rsa-private-key-file=" + keyFile;

        runner.withPropertyValues(fileProperty)
                .run(
                        first ->
                                runner.withPropertyValues(fileProperty)
                                        .run(
                                                second -> {
                                                    assertThat(publishedJwks(first))
                                                            .isEqualTo(publishedJwks(second));
                                                    assertThat(publishedKeys(first))
                                                            .singleElement()
                                                            .satisfies(
                                                                    key ->
                                                                            assertThat(
                                                                                            key
                                                                                                    .getKeyID())
                                                                                    .isEqualTo(
                                                                                            thumbprint(
                                                                                                    pem)));
                                                    final Jwt token = sign(first, "alice");
                                                    assertThat(token.getHeaders().get("kid"))
                                                            .isEqualTo(thumbprint(pem));
                                                    assertThat(
                                                                    verifier(second)
                                                                            .decode(
                                                                                    token
                                                                                            .getTokenValue())
                                                                            .getSubject())
                                                            .isEqualTo("alice");
                                                }));
    }

    @Test
    void inlineKey_matchesFileKeyAndAcceptsEscapedNewlines() throws Exception {
        final Path keyFile = Files.writeString(tempDir.resolve("jwt.pem"), pem);
        final String singleLine = pem.strip().replace("\n", "\\n");

        runner.withPropertyValues("app.auth.jwt.rsa-private-key=" + singleLine)
                .run(
                        inline ->
                                runner.withPropertyValues(
                                                "app.auth.jwt.rsa-private-key-file=" + keyFile)
                                        .run(
                                                file -> {
                                                    assertThat(publishedJwks(inline))
                                                            .isEqualTo(publishedJwks(file));
                                                    final Jwt token = sign(inline, "bob");
                                                    assertThat(
                                                                    verifier(file)
                                                                            .decode(
                                                                                    token
                                                                                            .getTokenValue())
                                                                            .getSubject())
                                                            .isEqualTo("bob");
                                                }));
    }

    @Test
    void verificationSource_holdsNoPrivateMaterial() {
        runner.withPropertyValues(
                        "app.auth.jwt.rsa-private-key=" + pem,
                        "app.auth.jwt.previous-rsa-key=" + otherPem)
                .run(
                        context -> {
                            final List<JWK> keys = sourceKeys(context);
                            assertThat(keys).hasSize(2);
                            assertThat(keys)
                                    .allSatisfy(
                                            key -> {
                                                assertThat(key.isPrivate()).isFalse();
                                                assertThat(key.toJSONObject())
                                                        .doesNotContainKeys(
                                                                "d", "p", "q", "dp", "dq", "qi");
                                                assertThat(key.getKeyUse().identifier())
                                                        .isEqualTo("sig");
                                            });
                            assertThat(
                                            context.getBean(JwtSigningKeys.class)
                                                    .signingKeySet()
                                                    .getKeys()
                                                    .get(0)
                                                    .isPrivate())
                                    .isTrue();
                        });
    }

    @Test
    void tokenFromOtherKey_isRejected() {
        runner.withPropertyValues("app.auth.jwt.rsa-private-key=" + otherPem)
                .run(
                        other ->
                                runner.withPropertyValues("app.auth.jwt.rsa-private-key=" + pem)
                                        .run(
                                                context -> {
                                                    final Jwt token = sign(other, "eve");
                                                    assertThatThrownBy(
                                                                    () ->
                                                                            verifier(context)
                                                                                    .decode(
                                                                                            token
                                                                                                    .getTokenValue()))
                                                            .isInstanceOf(BadJwtException.class);
                                                }));
    }

    @Test
    void previousKey_isPublishedAndVerifiesButNeverSigns() throws Exception {
        final Path previousFile = Files.writeString(tempDir.resolve("previous.pem"), pem);

        runner.withPropertyValues("app.auth.jwt.rsa-private-key=" + pem)
                .run(
                        old ->
                                runner.withPropertyValues(
                                                "app.auth.jwt.rsa-private-key=" + otherPem,
                                                "app.auth.jwt.previous-rsa-key-file="
                                                        + previousFile)
                                        .run(
                                                rotated -> {
                                                    assertThat(publishedKeys(rotated))
                                                            .extracting(JWK::getKeyID)
                                                            .containsExactly(
                                                                    thumbprint(otherPem),
                                                                    thumbprint(pem));
                                                    assertThat(
                                                                    rotated.getBean(
                                                                                    JwtSigningKeys
                                                                                            .class)
                                                                            .previous()
                                                                            .orElseThrow()
                                                                            .isPrivate())
                                                            .isFalse();
                                                    final Jwt oldToken = sign(old, "carol");
                                                    assertThat(
                                                                    verifier(rotated)
                                                                            .decode(
                                                                                    oldToken
                                                                                            .getTokenValue())
                                                                            .getSubject())
                                                            .isEqualTo("carol");
                                                    assertThat(
                                                                    sign(rotated, "dave")
                                                                            .getHeaders()
                                                                            .get("kid"))
                                                            .isEqualTo(thumbprint(otherPem));
                                                }));
    }

    @Test
    void previousKey_acceptsPublicKeyPem() throws Exception {
        final RSAKey key = RsaPemKeys.parsePrivateKey(pem, "test");
        final String publicPem =
                "-----BEGIN PUBLIC KEY-----\n"
                        + Base64.getMimeEncoder().encodeToString(key.toRSAPublicKey().getEncoded())
                        + "\n-----END PUBLIC KEY-----\n";

        runner.withPropertyValues(
                        "app.auth.jwt.rsa-private-key=" + otherPem,
                        "app.auth.jwt.previous-rsa-key=" + publicPem)
                .run(
                        context ->
                                assertThat(publishedKeys(context))
                                        .extracting(JWK::getKeyID)
                                        .containsExactly(thumbprint(otherPem), thumbprint(pem)));
    }

    @Test
    void prodProfileWithoutKey_failsFast() {
        final Path generated = tempDir.resolve("data/jwt-signing-key.pem");

        runner.withInitializer(context -> context.getEnvironment().setActiveProfiles("prod"))
                .withPropertyValues(
                        "app.auth.jwt.generate-if-missing=true",
                        "app.auth.jwt.generated-key-file=" + generated)
                .run(
                        context -> {
                            assertThat(context).hasFailed();
                            assertThat(rootCause(context.getStartupFailure()))
                                    .isInstanceOf(InvalidJwtSigningKeyException.class)
                                    .hasMessageContaining("No JWT signing key is configured")
                                    .hasMessageContaining("AUTH_JWT_RSA_PRIVATE_KEY_FILE");
                            assertThat(generated).doesNotExist();
                        });
    }

    @Test
    void withoutKeyAndWithoutOptIn_failsInAnyProfile() {
        final Path generated = tempDir.resolve("data/jwt-signing-key.pem");

        runner.withPropertyValues("app.auth.jwt.generated-key-file=" + generated)
                .run(
                        context -> {
                            assertThat(context).hasFailed();
                            assertThat(rootCause(context.getStartupFailure()))
                                    .isInstanceOf(InvalidJwtSigningKeyException.class)
                                    .hasMessageContaining("No JWT signing key is configured")
                                    .hasMessageContaining("AUTH_JWT_RSA_PRIVATE_KEY_FILE")
                                    .hasMessageContaining("AUTH_JWT_GENERATE_IF_MISSING");
                            assertThat(generated).doesNotExist();
                        });
    }

    @Test
    void prodProfileWithKey_starts() {
        runner.withInitializer(context -> context.getEnvironment().setActiveProfiles("prod"))
                .withPropertyValues("app.auth.jwt.rsa-private-key=" + pem)
                .run(context -> assertThat(context).hasNotFailed());
    }

    @Test
    void devWithoutKey_generatesPersistsAndReusesKey() throws Exception {
        final Path generated = tempDir.resolve("data/nested/jwt-signing-key.pem");
        final String property = "app.auth.jwt.generated-key-file=" + generated;

        runner.withInitializer(context -> context.getEnvironment().setActiveProfiles("dev"))
                .withPropertyValues(GENERATE, property)
                .run(
                        first -> {
                            assertThat(first).hasNotFailed();
                            assertThat(generated).exists();
                            if (Files.getFileStore(generated).supportsFileAttributeView("posix")) {
                                assertThat(
                                                PosixFilePermissions.toString(
                                                        Files.getPosixFilePermissions(generated)))
                                        .isEqualTo("rw-------");
                            }
                            final String saved =
                                    Files.readString(generated, StandardCharsets.US_ASCII);
                            assertThat(saved).startsWith("-----BEGIN PRIVATE KEY-----");

                            runner.withPropertyValues(GENERATE, property)
                                    .run(
                                            second -> {
                                                assertThat(publishedJwks(second))
                                                        .isEqualTo(publishedJwks(first));
                                                assertThat(
                                                                Files.readString(
                                                                        generated,
                                                                        StandardCharsets.US_ASCII))
                                                        .isEqualTo(saved);
                                                final Jwt token = sign(first, "frank");
                                                assertThat(
                                                                verifier(second)
                                                                        .decode(
                                                                                token
                                                                                        .getTokenValue())
                                                                        .getSubject())
                                                        .isEqualTo("frank");
                                            });
                        });
    }

    @Test
    void existingGeneratedKey_isReusedNotReplacedAndLoosePermissionsAreReported(
            final CapturedOutput output) throws Exception {
        // Also the path taken when another instance saved its key first
        final Path generated = tempDir.resolve("data/jwt-signing-key.pem");
        Files.createDirectories(generated.getParent());
        Files.writeString(generated, pem, StandardCharsets.US_ASCII);
        final boolean posix = Files.getFileStore(generated).supportsFileAttributeView("posix");
        if (posix) {
            Files.setPosixFilePermissions(generated, PosixFilePermissions.fromString("rw-r--r--"));
        }

        runner.withPropertyValues(GENERATE, "app.auth.jwt.generated-key-file=" + generated)
                .run(
                        context -> {
                            assertThat(context).hasNotFailed();
                            assertThat(publishedKeys(context))
                                    .extracting(JWK::getKeyID)
                                    .containsExactly(thumbprint(pem));
                            assertThat(Files.readString(generated, StandardCharsets.US_ASCII))
                                    .isEqualTo(pem);
                        });
        if (posix) {
            assertThat(output).contains("accessible by group or others", "chmod 600");
        }
        assertThat(output.getAll()).doesNotContain(base64Prefix(pem));
    }

    @Test
    void malformedPem_failsWithClearMessageWithoutKeyMaterial() {
        final String body = "c2VjcmV0LWJ5dGVzLW9mLWEta2V5";
        final String notBase64 =
                "-----BEGIN PRIVATE KEY-----\nnot*base64*keybody\n-----END PRIVATE KEY-----";
        final String notAKey =
                "-----BEGIN PRIVATE KEY-----\n" + body + "\n-----END PRIVATE KEY-----";
        final String pkcs1 =
                "-----BEGIN RSA PRIVATE KEY-----\n" + body + "\n-----END RSA PRIVATE KEY-----";

        assertStartupFails(notBase64, "not*base64", "not valid Base64");
        assertStartupFails(notAKey, body.substring(0, 16), "not a valid RSA private key");
        assertStartupFails(pkcs1, body.substring(0, 16), "openssl pkcs8 -topk8");
        assertStartupFails("raw-key-value-no-pem", "raw-key-value", "no PEM block");
        assertStartupFails(
                otherPem.replace("PRIVATE KEY", "RSA PRIVATE KEY"),
                base64Prefix(otherPem),
                "openssl pkcs8 -topk8");
    }

    @Test
    void malformedKeyFile_failsWithPath() throws Exception {
        final Path keyFile = Files.writeString(tempDir.resolve("broken.pem"), "garbage");

        runner.withPropertyValues("app.auth.jwt.rsa-private-key-file=" + keyFile)
                .run(
                        context ->
                                assertThat(rootCause(context.getStartupFailure()))
                                        .isInstanceOf(InvalidJwtSigningKeyException.class)
                                        .hasMessageContaining(keyFile.toString())
                                        .hasMessageContaining("no PEM block"));
    }

    @Test
    void bothInlineAndFile_isRejected() throws Exception {
        final Path keyFile = Files.writeString(tempDir.resolve("jwt.pem"), pem);

        runner.withPropertyValues(
                        "app.auth.jwt.rsa-private-key=" + pem,
                        "app.auth.jwt.rsa-private-key-file=" + keyFile)
                .run(
                        context ->
                                assertThat(rootCause(context.getStartupFailure()))
                                        .hasMessageContaining("configure only one"));
    }

    @Test
    void generatedKey_roundTripsThroughPem() {
        final RSAKey key = RsaPemKeys.generate();
        final RSAKey parsed = RsaPemKeys.parsePrivateKey(RsaPemKeys.toPkcs8Pem(key), "test");
        assertThat(parsed.getKeyID()).isEqualTo(key.getKeyID());
        assertThat(parsed.toPublicJWK()).isEqualTo(key.toPublicJWK());
    }

    private void assertStartupFails(
            final String value, final String keyMaterial, final String expected) {
        runner.withPropertyValues("app.auth.jwt.rsa-private-key=" + value)
                .run(
                        context -> {
                            assertThat(context).hasFailed();
                            assertThat(rootCause(context.getStartupFailure()))
                                    .isInstanceOf(InvalidJwtSigningKeyException.class)
                                    .hasMessageContaining("app.auth.jwt.rsa-private-key")
                                    .hasMessageContaining(expected)
                                    .hasMessageNotContaining(keyMaterial);
                        });
    }

    private static Jwt sign(final ApplicationContext context, final String subject) {
        final Instant now = Instant.now();
        final JwtClaimsSet claims =
                JwtClaimsSet.builder()
                        .issuer("http://localhost:8080")
                        .subject(subject)
                        .issuedAt(now)
                        .expiresAt(now.plusSeconds(60))
                        .build();
        return context.getBean(JwtEncoder.class).encode(JwtEncoderParameters.from(claims));
    }

    /** Decoder built only from the JWKS document the context publishes, as a resource server. */
    private static NimbusJwtDecoder verifier(final ApplicationContext context) throws Exception {
        final JWKSet published = JWKSet.parse(publishedJwks(context));
        final DefaultJWTProcessor<SecurityContext> processor = new DefaultJWTProcessor<>();
        processor.setJWSKeySelector(
                new JWSVerificationKeySelector<>(
                        JWSAlgorithm.RS256, new ImmutableJWKSet<>(published)));
        return new NimbusJwtDecoder(processor);
    }

    /** Same serialisation as the authorization server's JWKS endpoint. */
    @SuppressWarnings("unchecked")
    private static String publishedJwks(final ApplicationContext context) throws Exception {
        final JWKSource<SecurityContext> source = context.getBean(JWKSource.class);
        return new JWKSet(source.get(new JWKSelector(new JWKMatcher.Builder().build()), null))
                .toString();
    }

    private static List<JWK> publishedKeys(final ApplicationContext context) throws Exception {
        return JWKSet.parse(publishedJwks(context)).getKeys();
    }

    /** First 16 characters of the PEM's Base64 body. */
    private static String base64Prefix(final String privatePem) {
        return privatePem
                .lines()
                .filter(line -> !line.startsWith("-----"))
                .findFirst()
                .orElseThrow()
                .substring(0, 16);
    }

    @SuppressWarnings("unchecked")
    private static List<JWK> sourceKeys(final ApplicationContext context) throws Exception {
        final JWKSource<SecurityContext> source = context.getBean(JWKSource.class);
        return source.get(new JWKSelector(new JWKMatcher.Builder().build()), null);
    }

    private static String thumbprint(final String privatePem) throws Exception {
        return RsaPemKeys.parsePrivateKey(privatePem, "test")
                .toPublicJWK()
                .computeThumbprint()
                .toString();
    }

    private static Throwable rootCause(final Throwable throwable) {
        Throwable cause = throwable;
        while (cause.getCause() != null) {
            cause = cause.getCause();
        }
        return cause;
    }

    private static KeyPair newKeyPair() throws Exception {
        final KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        return generator.generateKeyPair();
    }

    private static String pkcs8Pem(final KeyPair keyPair) {
        return "-----BEGIN PRIVATE KEY-----\n"
                + Base64.getMimeEncoder(64, new byte[] {'\n'})
                        .encodeToString(keyPair.getPrivate().getEncoded())
                + "\n-----END PRIVATE KEY-----\n";
    }
}
