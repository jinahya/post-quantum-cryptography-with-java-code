package com.github.jinahya.pqc.interop;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * ML-DSA-65 between the JDK's built-in provider and the {@code openssl} command (3.5 or later).
 * <p>
 * Keys travel as DER: public keys as X.509 {@code SubjectPublicKeyInfo}, private keys as PKCS #8.
 */
@Tag("interop")
class OpenSslMlDsaInteropTest {

    private static final String ALGORITHM = "ML-DSA-65";

    private static final byte[] MESSAGE = "hello, world".getBytes(StandardCharsets.US_ASCII);

    @BeforeAll
    static void assumeOpenSsl() {
        final String version;
        try {
            version = run(Path.of("."), "openssl", "version");
        } catch (final IOException | InterruptedException e) {
            assumeTrue(false, "openssl not found: " + e);
            return;
        }
        final var matcher = Pattern.compile("OpenSSL (\\d+)\\.(\\d+)").matcher(version);
        assumeTrue(matcher.find(), "unknown openssl version: " + version);
        final var major = Integer.parseInt(matcher.group(1));
        final var minor = Integer.parseInt(matcher.group(2));
        assumeTrue(major > 3 || (major == 3 && minor >= 5),
                   "openssl 3.5 or later required: " + version);
    }

    /**
     * Runs a command in the given directory and returns its output; fails unless it exits with
     * {@code 0}.
     */
    private static String run(final Path directory, final String... command)
            throws IOException, InterruptedException {
        final var process = new ProcessBuilder(List.of(command))
                .directory(directory.toFile())
                .redirectErrorStream(true)
                .start();
        final var output = new String(process.getInputStream().readAllBytes(),
                                      StandardCharsets.UTF_8);
        assertTrue(process.waitFor(30, TimeUnit.SECONDS),
                   "timed out: " + String.join(" ", command));
        assertEquals(0, process.exitValue(), () -> String.join(" ", command) + "\n" + output);
        return output;
    }

    /**
     * OpenSSL generates the key and signs; the JDK verifies.
     */
    @DisplayName("ML-DSA: OpenSSL signs, the JDK verifies")
    @Test
    void openSslSigns_jdkVerifies(@TempDir final Path dir) throws Exception {
        // ----------------------------------------------------------------------------------- given
        Files.write(dir.resolve("message"), MESSAGE);
        run(dir, "openssl", "genpkey", "-algorithm", ALGORITHM,
            "-outform", "DER", "-out", "private.der");
        run(dir, "openssl", "pkey", "-inform", "DER", "-in", "private.der",
            "-pubout", "-outform", "DER", "-out", "public.der");
        // ------------------------------------------------------------------------------------ when
        run(dir, "openssl", "pkeyutl", "-sign", "-rawin", "-keyform", "DER",
            "-inkey", "private.der", "-in", "message", "-out", "signature");
        // ------------------------------------------------------------------------------------ then
        final var publicKey = KeyFactory.getInstance("ML-DSA")
                .generatePublic(new X509EncodedKeySpec(
                        Files.readAllBytes(dir.resolve("public.der"))));
        final var verifier = Signature.getInstance("ML-DSA");
        verifier.initVerify(publicKey);
        verifier.update(MESSAGE);
        assertTrue(verifier.verify(Files.readAllBytes(dir.resolve("signature"))));
    }

    /**
     * The JDK generates the key and signs; OpenSSL verifies.
     */
    @DisplayName("ML-DSA: the JDK signs, OpenSSL verifies")
    @Test
    void jdkSigns_openSslVerifies(@TempDir final Path dir) throws Exception {
        // ----------------------------------------------------------------------------------- given
        final var keyPair = KeyPairGenerator.getInstance(ALGORITHM).generateKeyPair();
        final var signer = Signature.getInstance("ML-DSA");
        signer.initSign(keyPair.getPrivate());
        signer.update(MESSAGE);
        Files.write(dir.resolve("message"), MESSAGE);
        Files.write(dir.resolve("public.der"), keyPair.getPublic().getEncoded());
        // ------------------------------------------------------------------------------------ when
        Files.write(dir.resolve("signature"), signer.sign());
        final var output = run(dir, "openssl", "pkeyutl", "-verify", "-rawin",
                               "-pubin", "-keyform", "DER", "-inkey", "public.der",
                               "-in", "message", "-sigfile", "signature");
        // ------------------------------------------------------------------------------------ then
        assertTrue(output.contains("Signature Verified Successfully"), output);
    }

    /**
     * Private keys cross over too: OpenSSL signs with a JDK-generated PKCS #8 key, the JDK signs
     * with an OpenSSL-generated one.
     */
    @DisplayName("ML-DSA: private keys cross over between the JDK and OpenSSL")
    @Test
    void privateKeysCrossOver(@TempDir final Path dir) throws Exception {
        // ----------------------------------------------------------------------------------- given
        Files.write(dir.resolve("message"), MESSAGE);
        // JDK private key -> OpenSSL signs -> JDK verifies
        final var jdkKeyPair = KeyPairGenerator.getInstance(ALGORITHM).generateKeyPair();
        Files.write(dir.resolve("jdk-private.der"), jdkKeyPair.getPrivate().getEncoded());
        // ------------------------------------------------------------------------------------ when
        run(dir, "openssl", "pkeyutl", "-sign", "-rawin", "-keyform", "DER",
            "-inkey", "jdk-private.der", "-in", "message", "-out", "jdk-key.signature");
        // ------------------------------------------------------------------------------------ then
        final var verifier = Signature.getInstance("ML-DSA");
        verifier.initVerify(jdkKeyPair.getPublic());
        verifier.update(MESSAGE);
        assertTrue(verifier.verify(Files.readAllBytes(dir.resolve("jdk-key.signature"))));
        // ----------------------------------------------------------------------------------- given
        // OpenSSL private key -> JDK signs -> OpenSSL verifies
        run(dir, "openssl", "genpkey", "-algorithm", ALGORITHM,
            "-outform", "DER", "-out", "openssl-private.der");
        run(dir, "openssl", "pkey", "-inform", "DER", "-in", "openssl-private.der",
            "-pubout", "-outform", "DER", "-out", "openssl-public.der");
        final var privateKey = KeyFactory.getInstance("ML-DSA")
                .generatePrivate(new PKCS8EncodedKeySpec(
                        Files.readAllBytes(dir.resolve("openssl-private.der"))));
        // ------------------------------------------------------------------------------------ when
        final var signer = Signature.getInstance("ML-DSA");
        signer.initSign(privateKey);
        signer.update(MESSAGE);
        Files.write(dir.resolve("openssl-key.signature"), signer.sign());
        final var output = run(dir, "openssl", "pkeyutl", "-verify", "-rawin",
                               "-pubin", "-keyform", "DER", "-inkey", "openssl-public.der",
                               "-in", "message", "-sigfile", "openssl-key.signature");
        // ------------------------------------------------------------------------------------ then
        assertTrue(output.contains("Signature Verified Successfully"), output);
    }
}
