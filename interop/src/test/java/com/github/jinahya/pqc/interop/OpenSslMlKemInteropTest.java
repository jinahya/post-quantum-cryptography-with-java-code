package com.github.jinahya.pqc.interop;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.crypto.KEM;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.KeyPairGenerator;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * ML-KEM-768 between the JDK's built-in provider and the {@code openssl} command (3.5 or later).
 * <p>
 * Keys travel as DER: public keys as X.509 {@code SubjectPublicKeyInfo}, private keys as PKCS #8.
 * The ciphertext and the shared secret are raw bytes.
 */
@Tag("interop")
class OpenSslMlKemInteropTest {

    private static final String ALGORITHM = "ML-KEM-768";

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
     * OpenSSL generates the key pair and decapsulates; the JDK encapsulates with OpenSSL's public
     * key.
     */
    @DisplayName("ML-KEM: the JDK encapsulates, OpenSSL decapsulates")
    @Test
    void jdkEncapsulates_openSslDecapsulates(@TempDir final Path dir) throws Exception {
        // ----------------------------------------------------------------------------------- given
        run(dir, "openssl", "genpkey", "-algorithm", ALGORITHM,
            "-outform", "DER", "-out", "private.der");
        run(dir, "openssl", "pkey", "-inform", "DER", "-in", "private.der",
            "-pubout", "-outform", "DER", "-out", "public.der");
        final var publicKey = KeyFactory.getInstance("ML-KEM")
                .generatePublic(new X509EncodedKeySpec(
                        Files.readAllBytes(dir.resolve("public.der"))));
        // ------------------------------------------------------------------------------------ when
        final var encapsulated = KEM.getInstance("ML-KEM").newEncapsulator(publicKey).encapsulate();
        Files.write(dir.resolve("ciphertext"), encapsulated.encapsulation());
        run(dir, "openssl", "pkeyutl", "-decap", "-keyform", "DER", "-inkey", "private.der",
            "-in", "ciphertext", "-secret", "secret");
        // ------------------------------------------------------------------------------------ then
        assertArrayEquals(encapsulated.key().getEncoded(),
                          Files.readAllBytes(dir.resolve("secret")));
    }

    /**
     * The JDK generates the key pair and decapsulates; OpenSSL encapsulates with the JDK's public
     * key.
     */
    @DisplayName("ML-KEM: OpenSSL encapsulates, the JDK decapsulates")
    @Test
    void openSslEncapsulates_jdkDecapsulates(@TempDir final Path dir) throws Exception {
        // ----------------------------------------------------------------------------------- given
        final var keyPair = KeyPairGenerator.getInstance(ALGORITHM).generateKeyPair();
        Files.write(dir.resolve("public.der"), keyPair.getPublic().getEncoded());
        // ------------------------------------------------------------------------------------ when
        run(dir, "openssl", "pkeyutl", "-encap", "-pubin", "-keyform", "DER",
            "-inkey", "public.der", "-out", "ciphertext", "-secret", "secret");
        final var key = KEM.getInstance("ML-KEM").newDecapsulator(keyPair.getPrivate())
                .decapsulate(Files.readAllBytes(dir.resolve("ciphertext")));
        // ------------------------------------------------------------------------------------ then
        assertArrayEquals(Files.readAllBytes(dir.resolve("secret")), key.getEncoded());
    }

    /**
     * Private keys cross over too: OpenSSL decapsulates with a JDK-generated PKCS #8 key, the JDK
     * decapsulates with an OpenSSL-generated one.
     */
    @DisplayName("ML-KEM: private keys cross over between the JDK and OpenSSL")
    @Test
    void privateKeysCrossOver(@TempDir final Path dir) throws Exception {
        // ----------------------------------------------------------------------------------- given
        final var kem = KEM.getInstance("ML-KEM");
        // JDK private key -> OpenSSL decapsulates
        final var jdkKeyPair = KeyPairGenerator.getInstance(ALGORITHM).generateKeyPair();
        Files.write(dir.resolve("jdk-private.der"), jdkKeyPair.getPrivate().getEncoded());
        final var jdkEncapsulated = kem.newEncapsulator(jdkKeyPair.getPublic()).encapsulate();
        Files.write(dir.resolve("jdk.ciphertext"), jdkEncapsulated.encapsulation());
        // ------------------------------------------------------------------------------------ when
        run(dir, "openssl", "pkeyutl", "-decap", "-keyform", "DER", "-inkey", "jdk-private.der",
            "-in", "jdk.ciphertext", "-secret", "jdk.secret");
        // ------------------------------------------------------------------------------------ then
        assertArrayEquals(jdkEncapsulated.key().getEncoded(),
                          Files.readAllBytes(dir.resolve("jdk.secret")));
        // ----------------------------------------------------------------------------------- given
        // OpenSSL private key -> JDK decapsulates
        run(dir, "openssl", "genpkey", "-algorithm", ALGORITHM,
            "-outform", "DER", "-out", "openssl-private.der");
        run(dir, "openssl", "pkey", "-inform", "DER", "-in", "openssl-private.der",
            "-pubout", "-outform", "DER", "-out", "openssl-public.der");
        run(dir, "openssl", "pkeyutl", "-encap", "-pubin", "-keyform", "DER",
            "-inkey", "openssl-public.der",
            "-out", "openssl.ciphertext", "-secret", "openssl.secret");
        final var privateKey = KeyFactory.getInstance("ML-KEM")
                .generatePrivate(new PKCS8EncodedKeySpec(
                        Files.readAllBytes(dir.resolve("openssl-private.der"))));
        // ------------------------------------------------------------------------------------ when
        final var key = kem.newDecapsulator(privateKey)
                .decapsulate(Files.readAllBytes(dir.resolve("openssl.ciphertext")));
        // ------------------------------------------------------------------------------------ then
        assertArrayEquals(Files.readAllBytes(dir.resolve("openssl.secret")), key.getEncoded());
    }
}
