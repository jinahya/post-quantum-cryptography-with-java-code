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
 * ML-DSA-65 between the JDK's built-in provider and Go {@code crypto/mldsa} and
 * {@code crypto/x509} (1.27 or later).
 * <p>
 * The Go side is {@code src/test/go/mldsa/main.go}, run with {@code go run}. Keys travel as DER:
 * public keys as X.509 {@code SubjectPublicKeyInfo}, private keys as PKCS #8.
 */
@Tag("interop")
class GoMlDsaInteropTest {

    private static final String ALGORITHM = "ML-DSA-65";

    private static final Path SCRIPT =
            Path.of("src", "test", "go", "mldsa", "main.go").toAbsolutePath();

    private static final byte[] MESSAGE = "hello, world".getBytes(StandardCharsets.US_ASCII);

    @BeforeAll
    static void assumeGo() {
        final String version;
        try {
            version = run(Path.of("."), "go", "version");
        } catch (final IOException | InterruptedException e) {
            assumeTrue(false, "go not found: " + e);
            return;
        }
        final var matcher = Pattern.compile("go(\\d+)\\.(\\d+)").matcher(version);
        assumeTrue(matcher.find(), "unknown go version: " + version);
        final var major = Integer.parseInt(matcher.group(1));
        final var minor = Integer.parseInt(matcher.group(2));
        assumeTrue(major > 1 || (major == 1 && minor >= 27),
                   "go 1.27 or later required: " + version);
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
        assertTrue(process.waitFor(180, TimeUnit.SECONDS),
                   "timed out: " + String.join(" ", command));
        assertEquals(0, process.exitValue(), () -> String.join(" ", command) + "\n" + output);
        return output;
    }

    private static void go(final Path dir, final String command)
            throws IOException, InterruptedException {
        run(dir, "go", "run", SCRIPT.toString(), command, dir.toString());
    }

    private static boolean jdkVerify(final Path dir) throws Exception {
        final var publicKey = KeyFactory.getInstance("ML-DSA")
                .generatePublic(new X509EncodedKeySpec(
                        Files.readAllBytes(dir.resolve("public.der"))));
        final var verifier = Signature.getInstance("ML-DSA");
        verifier.initVerify(publicKey);
        verifier.update(Files.readAllBytes(dir.resolve("message")));
        return verifier.verify(Files.readAllBytes(dir.resolve("signature")));
    }

    /**
     * Go generates the key and signs; the JDK verifies.
     */
    @DisplayName("ML-DSA: Go signs, the JDK verifies")
    @Test
    void goSigns_jdkVerifies(@TempDir final Path dir) throws Exception {
        // ----------------------------------------------------------------------------------- given
        Files.write(dir.resolve("message"), MESSAGE);
        go(dir, "keygen");
        // ------------------------------------------------------------------------------------ when
        go(dir, "sign");
        // ------------------------------------------------------------------------------------ then
        assertTrue(jdkVerify(dir));
    }

    /**
     * The JDK generates the key and signs; Go verifies.
     */
    @DisplayName("ML-DSA: the JDK signs, Go verifies")
    @Test
    void jdkSigns_goVerifies(@TempDir final Path dir) throws Exception {
        // ----------------------------------------------------------------------------------- given
        final var keyPair = KeyPairGenerator.getInstance(ALGORITHM).generateKeyPair();
        final var signer = Signature.getInstance("ML-DSA");
        signer.initSign(keyPair.getPrivate());
        signer.update(MESSAGE);
        Files.write(dir.resolve("message"), MESSAGE);
        Files.write(dir.resolve("public.der"), keyPair.getPublic().getEncoded());
        // ------------------------------------------------------------------------------------ when
        Files.write(dir.resolve("signature"), signer.sign());
        // ------------------------------------------------------------------------------------ then
        go(dir, "verify");
    }

    /**
     * Private keys cross over too: Go signs with a JDK-generated PKCS #8 key, the JDK signs with a
     * Go-generated one.
     */
    @DisplayName("ML-DSA: private keys cross over between the JDK and Go")
    @Test
    void privateKeysCrossOver(@TempDir final Path dir) throws Exception {
        // ----------------------------------------------------------------------------------- given
        Files.write(dir.resolve("message"), MESSAGE);
        // JDK private key -> Go signs -> JDK verifies
        final var keyPair = KeyPairGenerator.getInstance(ALGORITHM).generateKeyPair();
        Files.write(dir.resolve("private.der"), keyPair.getPrivate().getEncoded());
        Files.write(dir.resolve("public.der"), keyPair.getPublic().getEncoded());
        // ------------------------------------------------------------------------------------ when
        go(dir, "sign");
        // ------------------------------------------------------------------------------------ then
        assertTrue(jdkVerify(dir));
        // ----------------------------------------------------------------------------------- given
        // Go private key -> JDK signs -> Go verifies
        go(dir, "keygen");
        final var privateKey = KeyFactory.getInstance("ML-DSA")
                .generatePrivate(new PKCS8EncodedKeySpec(
                        Files.readAllBytes(dir.resolve("private.der"))));
        // ------------------------------------------------------------------------------------ when
        final var signer = Signature.getInstance("ML-DSA");
        signer.initSign(privateKey);
        signer.update(MESSAGE);
        Files.write(dir.resolve("signature"), signer.sign());
        // ------------------------------------------------------------------------------------ then
        go(dir, "verify");
    }
}
