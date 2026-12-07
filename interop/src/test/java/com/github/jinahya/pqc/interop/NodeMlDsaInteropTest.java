package com.github.jinahya.pqc.interop;

import org.junit.jupiter.api.*;
import org.junit.jupiter.api.io.*;

import java.io.*;
import java.nio.charset.*;
import java.nio.file.*;
import java.security.*;
import java.security.spec.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.regex.*;

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.*;

/**
 * ML-DSA-65 between the JDK's built-in provider and Node.js {@code node:crypto} (24.6 or later).
 * <p>
 * The Node.js side is {@code src/test/node/mldsa.mjs}. Keys travel as DER: public keys as X.509
 * {@code SubjectPublicKeyInfo}, private keys as PKCS #8.
 */
@Tag("interop")
class NodeMlDsaInteropTest {

    private static final String ALGORITHM_ML_DSA = "ML-DSA";

    private static final String ALGORITHM_ML_DSA_65 = "ML-DSA-65";

    private static final Path SCRIPT =
            Path.of("src", "test", "node", "mldsa.mjs").toAbsolutePath();

    private static final byte[] MESSAGE = "hello, world".getBytes(StandardCharsets.US_ASCII);

    /**
     * Skips the tests unless Node.js 24.6 or later is installed.
     */
    @BeforeAll
    static void assumeNode() {
        final String version;
        try {
            version = run(Path.of("."), "node", "--version");
        } catch (final IOException | InterruptedException e) {
            assumeTrue(false, "node not found: " + e);
            return;
        }
        final var matcher = Pattern.compile("v(\\d+)\\.(\\d+)").matcher(version);
        assumeTrue(matcher.find(), "unknown node version: " + version);
        final var major = Integer.parseInt(matcher.group(1));
        final var minor = Integer.parseInt(matcher.group(2));
        assumeTrue(major > 24 || (major == 24 && minor >= 6),
                   "node 24.6 or later required: " + version);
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
     * Runs {@link #SCRIPT} with {@code node}, passing the given command and directory; the script
     * reads and writes its files in that directory.
     */
    private static void node(final Path dir, final String command)
            throws IOException, InterruptedException {
        run(dir, "node", SCRIPT.toString(), command, dir.toString());
    }

    private static boolean jdkVerify(final Path dir) throws Exception {
        final var publicKey = KeyFactory.getInstance(ALGORITHM_ML_DSA)
                .generatePublic(new X509EncodedKeySpec(
                        Files.readAllBytes(dir.resolve("public.der"))));
        final var verifier = Signature.getInstance(ALGORITHM_ML_DSA);
        verifier.initVerify(publicKey);
        verifier.update(Files.readAllBytes(dir.resolve("message")));
        return verifier.verify(Files.readAllBytes(dir.resolve("signature")));
    }

    /**
     * Node.js generates the key and signs; the JDK verifies.
     */
    @DisplayName("ML-DSA: Node.js signs, the JDK verifies")
    @Test
    void nodeSigns_jdkVerifies(@TempDir final Path dir) throws Exception {
        // ----------------------------------------------------------------------------------- given
        Files.write(dir.resolve("message"), MESSAGE);
        node(dir, "keygen");
        // ------------------------------------------------------------------------------------ when
        node(dir, "sign");
        // ------------------------------------------------------------------------------------ then
        assertTrue(jdkVerify(dir));
    }

    /**
     * The JDK generates the key and signs; Node.js verifies.
     */
    @DisplayName("ML-DSA: the JDK signs, Node.js verifies")
    @Test
    void jdkSigns_nodeVerifies(@TempDir final Path dir) throws Exception {
        // ----------------------------------------------------------------------------------- given
        final var keyPair = KeyPairGenerator.getInstance(ALGORITHM_ML_DSA_65).generateKeyPair();
        final var signer = Signature.getInstance(ALGORITHM_ML_DSA);
        signer.initSign(keyPair.getPrivate());
        signer.update(MESSAGE);
        Files.write(dir.resolve("message"), MESSAGE);
        Files.write(dir.resolve("public.der"), keyPair.getPublic().getEncoded());
        // ------------------------------------------------------------------------------------ when
        Files.write(dir.resolve("signature"), signer.sign());
        // ------------------------------------------------------------------------------------ then
        node(dir, "verify");
    }

    /**
     * Private keys cross over too: Node.js signs with a JDK-generated PKCS #8 key, the JDK signs
     * with a Node.js-generated one.
     */
    @DisplayName("ML-DSA: private keys cross over between the JDK and Node.js")
    @Test
    void privateKeysCrossOver(@TempDir final Path dir) throws Exception {
        // ----------------------------------------------------------------------------------- given
        Files.write(dir.resolve("message"), MESSAGE);
        // JDK private key -> Node.js signs -> JDK verifies
        final var keyPair = KeyPairGenerator.getInstance(ALGORITHM_ML_DSA_65).generateKeyPair();
        Files.write(dir.resolve("private.der"), keyPair.getPrivate().getEncoded());
        Files.write(dir.resolve("public.der"), keyPair.getPublic().getEncoded());
        // ------------------------------------------------------------------------------------ when
        node(dir, "sign");
        // ------------------------------------------------------------------------------------ then
        assertTrue(jdkVerify(dir));
        // ----------------------------------------------------------------------------------- given
        // Node.js private key -> JDK signs -> Node.js verifies
        node(dir, "keygen");
        final var privateKey = KeyFactory.getInstance(ALGORITHM_ML_DSA)
                .generatePrivate(new PKCS8EncodedKeySpec(
                        Files.readAllBytes(dir.resolve("private.der"))));
        // ------------------------------------------------------------------------------------ when
        final var signer = Signature.getInstance(ALGORITHM_ML_DSA);
        signer.initSign(privateKey);
        signer.update(MESSAGE);
        Files.write(dir.resolve("signature"), signer.sign());
        // ------------------------------------------------------------------------------------ then
        node(dir, "verify");
    }
}
