package com.github.jinahya.pqc.interop;

import org.junit.jupiter.api.*;
import org.junit.jupiter.api.io.*;

import javax.crypto.*;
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
 * ML-KEM-768 between the JDK's built-in provider and Node.js {@code node:crypto} (24.7 or later).
 * <p>
 * The Node.js side is {@code src/test/node/mlkem.mjs}. Keys travel as DER: public keys as X.509
 * {@code SubjectPublicKeyInfo}, private keys as PKCS #8.
 */
@Tag("interop")
class NodeMlKemInteropTest {

    private static final String ALGORITHM_ML_KEM = "ML-KEM";

    private static final String ALGORITHM_ML_KEM_768 = "ML-KEM-768";

    private static final Path SCRIPT =
            Path.of("src", "test", "node", "mlkem.mjs").toAbsolutePath();

    /**
     * Skips the tests unless Node.js 24.7 or later is installed.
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
        assumeTrue(major > 24 || (major == 24 && minor >= 7),
                   "node 24.7 or later required: " + version);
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

    /**
     * Node.js generates the key pair and decapsulates; the JDK encapsulates with Node.js's public
     * key.
     */
    @DisplayName("ML-KEM: the JDK encapsulates, Node.js decapsulates")
    @Test
    void jdkEncapsulates_nodeDecapsulates(@TempDir final Path dir) throws Exception {
        // ----------------------------------------------------------------------------------- given
        node(dir, "keygen");
        final var publicKey = KeyFactory.getInstance(ALGORITHM_ML_KEM)
                .generatePublic(new X509EncodedKeySpec(
                        Files.readAllBytes(dir.resolve("public.der"))));
        // ------------------------------------------------------------------------------------ when
        final var encapsulated = KEM.getInstance(ALGORITHM_ML_KEM).newEncapsulator(publicKey)
                .encapsulate();
        Files.write(dir.resolve("ciphertext"), encapsulated.encapsulation());
        node(dir, "decap");
        // ------------------------------------------------------------------------------------ then
        assertArrayEquals(encapsulated.key().getEncoded(),
                          Files.readAllBytes(dir.resolve("secret")));
    }

    /**
     * The JDK generates the key pair and decapsulates; Node.js encapsulates with the JDK's public
     * key.
     */
    @DisplayName("ML-KEM: Node.js encapsulates, the JDK decapsulates")
    @Test
    void nodeEncapsulates_jdkDecapsulates(@TempDir final Path dir) throws Exception {
        // ----------------------------------------------------------------------------------- given
        final var keyPair = KeyPairGenerator.getInstance(ALGORITHM_ML_KEM_768).generateKeyPair();
        Files.write(dir.resolve("public.der"), keyPair.getPublic().getEncoded());
        // ------------------------------------------------------------------------------------ when
        node(dir, "encap");
        final var secret = KEM.getInstance(ALGORITHM_ML_KEM).newDecapsulator(keyPair.getPrivate())
                .decapsulate(Files.readAllBytes(dir.resolve("ciphertext")));
        // ------------------------------------------------------------------------------------ then
        assertArrayEquals(Files.readAllBytes(dir.resolve("secret")), secret.getEncoded());
    }

    /**
     * Private keys cross over too: Node.js decapsulates with a JDK-generated PKCS #8 key, the JDK
     * decapsulates with a Node.js-generated one.
     */
    @DisplayName("ML-KEM: private keys cross over between the JDK and Node.js")
    @Test
    void privateKeysCrossOver(@TempDir final Path dir) throws Exception {
        // ----------------------------------------------------------------------------------- given
        final var kem = KEM.getInstance(ALGORITHM_ML_KEM);
        // JDK private key -> Node.js decapsulates
        final var keyPair = KeyPairGenerator.getInstance(ALGORITHM_ML_KEM_768).generateKeyPair();
        Files.write(dir.resolve("private.der"), keyPair.getPrivate().getEncoded());
        final var encapsulated = kem.newEncapsulator(keyPair.getPublic()).encapsulate();
        Files.write(dir.resolve("ciphertext"), encapsulated.encapsulation());
        // ------------------------------------------------------------------------------------ when
        node(dir, "decap");
        // ------------------------------------------------------------------------------------ then
        assertArrayEquals(encapsulated.key().getEncoded(),
                          Files.readAllBytes(dir.resolve("secret")));
        // ----------------------------------------------------------------------------------- given
        // Node.js private key -> JDK decapsulates
        node(dir, "keygen");
        node(dir, "encap");
        final var privateKey = KeyFactory.getInstance(ALGORITHM_ML_KEM)
                .generatePrivate(new PKCS8EncodedKeySpec(
                        Files.readAllBytes(dir.resolve("private.der"))));
        // ------------------------------------------------------------------------------------ when
        final var secret = kem.newDecapsulator(privateKey)
                .decapsulate(Files.readAllBytes(dir.resolve("ciphertext")));
        // ------------------------------------------------------------------------------------ then
        assertArrayEquals(Files.readAllBytes(dir.resolve("secret")), secret.getEncoded());
    }
}
