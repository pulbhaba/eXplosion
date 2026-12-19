package com.akbo.auth.api.jose;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;

import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.interfaces.RSAPrivateCrtKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.RSAPublicKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Reads, generates and writes RSA keys in PEM form for JWT signing. Every key gets its RFC 7638
 * thumbprint as {@code kid}, so the same key always publishes the same key id.
 *
 * <p>Error messages name the key source only; they never contain key material.
 */
public final class RsaPemKeys {

    /** Smallest accepted modulus, in bits. */
    public static final int MIN_KEY_SIZE = 2048;

    private static final Pattern PEM_BLOCK =
            Pattern.compile("-----BEGIN ([A-Z0-9 ]+)-----(.*?)-----END \\1-----", Pattern.DOTALL);
    private static final String PKCS8_PRIVATE_KEY = "PRIVATE KEY";
    private static final String PUBLIC_KEY = "PUBLIC KEY";
    private static final String CONVERT_HINT =
            "; generate one with `openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048"
                    + " -out jwt-signing-key.pem`";

    private RsaPemKeys() {}

    /**
     * Parses an unencrypted PKCS#8 RSA private key and derives its public key.
     *
     * @param pem PEM text; literal {@code \n} sequences are accepted for single-line values
     * @param source human-readable description of where the value came from, used in errors
     * @return a signing JWK holding the private and public key
     */
    public static RSAKey parsePrivateKey(final String pem, final String source) {
        final PemBlock block = readBlock(pem, source);
        if (!PKCS8_PRIVATE_KEY.equals(block.type())) {
            throw invalid(
                    source,
                    "expected an unencrypted PKCS#8 'BEGIN PRIVATE KEY' block but found 'BEGIN "
                            + block.type()
                            + "'"
                            + conversionHint(block.type()));
        }
        return signingKey(privateKey(block.der(), source), source);
    }

    /**
     * Parses a key whose public part should be published for verification only. Accepts a PKCS#8
     * private key (the public key is derived and the private key discarded) or an X.509 {@code
     * BEGIN PUBLIC KEY} block.
     */
    public static RSAKey parseVerificationKey(final String pem, final String source) {
        final PemBlock block = readBlock(pem, source);
        if (PKCS8_PRIVATE_KEY.equals(block.type())) {
            return signingKey(privateKey(block.der(), source), source).toPublicJWK();
        }
        if (PUBLIC_KEY.equals(block.type())) {
            final RSAPublicKey publicKey;
            try {
                publicKey =
                        (RSAPublicKey)
                                KeyFactory.getInstance("RSA")
                                        .generatePublic(new X509EncodedKeySpec(block.der()));
            } catch (final GeneralSecurityException | ClassCastException ex) {
                throw invalid(source, "the 'BEGIN PUBLIC KEY' block is not a valid RSA public key");
            }
            checkSize(publicKey, source);
            return withThumbprint(new RSAKey.Builder(publicKey), publicKey, source);
        }
        throw invalid(
                source,
                "expected a 'BEGIN PRIVATE KEY' or 'BEGIN PUBLIC KEY' block but found 'BEGIN "
                        + block.type()
                        + "'"
                        + conversionHint(block.type()));
    }

    /** Generates a new 2048-bit RSA signing key. */
    public static RSAKey generate() {
        try {
            final KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(MIN_KEY_SIZE);
            final KeyPair keyPair = generator.generateKeyPair();
            return signingKey((RSAPrivateCrtKey) keyPair.getPrivate(), "generated key");
        } catch (final GeneralSecurityException ex) {
            throw new IllegalStateException("Failed to generate an RSA key pair", ex);
        }
    }

    /** Encodes the private key of a signing JWK as an unencrypted PKCS#8 PEM. */
    public static String toPkcs8Pem(final RSAKey key) {
        final PrivateKey privateKey;
        try {
            privateKey = key.toPrivateKey();
        } catch (final JOSEException ex) {
            throw new IllegalStateException("The RSA key has no private part", ex);
        }
        final String body =
                Base64.getMimeEncoder(64, new byte[] {'\n'})
                        .encodeToString(privateKey.getEncoded());
        return "-----BEGIN PRIVATE KEY-----\n" + body + "\n-----END PRIVATE KEY-----\n";
    }

    private static PemBlock readBlock(final String pem, final String source) {
        if (pem == null || pem.isBlank()) {
            throw invalid(source, "the value is empty");
        }
        final Matcher matcher = PEM_BLOCK.matcher(pem.replace("\\n", "\n"));
        if (!matcher.find()) {
            throw invalid(source, "no PEM block ('-----BEGIN ...-----') was found" + CONVERT_HINT);
        }
        final byte[] der;
        try {
            der = Base64.getDecoder().decode(matcher.group(2).replaceAll("\\s", ""));
        } catch (final IllegalArgumentException ex) {
            throw invalid(source, "the PEM body is not valid Base64");
        }
        return new PemBlock(matcher.group(1), der);
    }

    private static RSAPrivateCrtKey privateKey(final byte[] der, final String source) {
        try {
            final PrivateKey key =
                    KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(der));
            if (key instanceof RSAPrivateCrtKey crtKey) {
                return crtKey;
            }
            throw invalid(source, "the private key lacks the CRT parameters needed to derive it");
        } catch (final GeneralSecurityException ex) {
            throw invalid(source, "the 'BEGIN PRIVATE KEY' block is not a valid RSA private key");
        }
    }

    private static RSAKey signingKey(final RSAPrivateCrtKey privateKey, final String source) {
        final RSAPublicKey publicKey;
        try {
            publicKey =
                    (RSAPublicKey)
                            KeyFactory.getInstance("RSA")
                                    .generatePublic(
                                            new RSAPublicKeySpec(
                                                    privateKey.getModulus(),
                                                    privateKey.getPublicExponent()));
        } catch (final GeneralSecurityException ex) {
            throw invalid(source, "the public key could not be derived from the private key");
        }
        checkSize(publicKey, source);
        return withThumbprint(
                new RSAKey.Builder(publicKey).privateKey(privateKey), publicKey, source);
    }

    private static RSAKey withThumbprint(
            final RSAKey.Builder builder, final RSAPublicKey publicKey, final String source) {
        try {
            final String kid = new RSAKey.Builder(publicKey).build().computeThumbprint().toString();
            return builder.keyUse(KeyUse.SIGNATURE).keyID(kid).build();
        } catch (final JOSEException ex) {
            throw invalid(source, "the key thumbprint could not be computed");
        }
    }

    private static void checkSize(final RSAPublicKey publicKey, final String source) {
        if (publicKey.getModulus().bitLength() < MIN_KEY_SIZE) {
            throw invalid(
                    source,
                    "the RSA key is "
                            + publicKey.getModulus().bitLength()
                            + " bits; at least "
                            + MIN_KEY_SIZE
                            + " bits are required");
        }
    }

    private static String conversionHint(final String type) {
        if ("RSA PRIVATE KEY".equals(type)) {
            return "; convert a PKCS#1 key with `openssl pkcs8 -topk8 -nocrypt -in old.pem -out"
                    + " jwt-signing-key.pem`";
        }
        if ("ENCRYPTED PRIVATE KEY".equals(type)) {
            return "; encrypted keys are not supported, decrypt it with `openssl pkcs8 -in"
                    + " encrypted.pem -out jwt-signing-key.pem`";
        }
        return CONVERT_HINT;
    }

    private static InvalidJwtSigningKeyException invalid(final String source, final String reason) {
        return new InvalidJwtSigningKeyException(
                "Invalid JWT RSA key from " + source + ": " + reason);
    }

    private record PemBlock(String type, byte[] der) {}
}
