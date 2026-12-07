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
 * ML-KEM-768 between the JDK's built-in provider and Go {@code crypto/mlkem} (1.24 or later).
 * <p>
 * The Go side is {@code src/test/go/mlkem/main.go}, run with {@code go run}. Go exchanges raw keys
 * only: the 1184-byte encapsulation key and the 64-byte seed. The JDK takes DER, so this test adds
 * or removes the fixed DER headers itself (RFC 9935).
 */
@Tag("interop")
class GoMlKemInteropTest {

    private static final String ALGORITHM_ML_KEM = "ML-KEM";

    private static final String ALGORITHM_ML_KEM_768 = "ML-KEM-768";

    private static final Path SCRIPT =
            Path.of("src", "test", "go", "mlkem", "main.go").toAbsolutePath();

    /**
     * {@code SubjectPublicKeyInfo} up to the 1184-byte key:
     * {@code SEQUENCE { SEQUENCE { id-alg-ml-kem-768 }, BIT STRING (0 unused bits) }}.
     */
    private static final byte[] SPKI_PREFIX = HexFormat.of().parseHex(
            "308204b2" + "300b" + "0609608648016503040402" + "038204a1" + "00");

    /**
     * PKCS #8 {@code OneAsymmetricKey} up to the 64-byte seed:
     * {@code SEQUENCE { INTEGER 0, SEQUENCE { id-alg-ml-kem-768 }, OCTET STRING { [0] seed } }}.
     */
    private static final byte[] PKCS8_SEED_PREFIX = HexFormat.of().parseHex(
            "3054" + "020100" + "300b" + "0609608648016503040402" + "0442" + "8040");

    /**
     * Skips the tests unless Go 1.24 or later is installed.
     */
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
        assumeTrue(major > 1 || (major == 1 && minor >= 24),
                   "go 1.24 or later required: " + version);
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
        assertTrue(process.waitFor(120, TimeUnit.SECONDS),
                   "timed out: " + String.join(" ", command));
        assertEquals(0, process.exitValue(), () -> String.join(" ", command) + "\n" + output);
        return output;
    }

    /**
     * Runs {@link #SCRIPT} with {@code go run}, passing the given command and directory; the script
     * reads and writes its files in that directory.
     */
    private static void go(final Path dir, final String command)
            throws IOException, InterruptedException {
        run(dir, "go", "run", SCRIPT.toString(), command, dir.toString());
    }

    private static byte[] concat(final byte[] prefix, final byte[] raw) {
        final var result = Arrays.copyOf(prefix, prefix.length + raw.length);
        System.arraycopy(raw, 0, result, prefix.length, raw.length);
        return result;
    }

    private static byte[] strip(final byte[] prefix, final byte[] der) {
        assertArrayEquals(prefix, Arrays.copyOf(der, prefix.length), "unexpected DER header");
        return Arrays.copyOfRange(der, prefix.length, der.length);
    }

    /**
     * Go generates the key pair and decapsulates; the JDK encapsulates with Go's public key.
     */
    @DisplayName("ML-KEM: the JDK encapsulates, Go decapsulates")
    @Test
    void jdkEncapsulates_goDecapsulates(@TempDir final Path dir) throws Exception {
        // ----------------------------------------------------------------------------------- given
        go(dir, "keygen");
        final var publicKey = KeyFactory.getInstance(ALGORITHM_ML_KEM).generatePublic(
                new X509EncodedKeySpec(
                        concat(SPKI_PREFIX, Files.readAllBytes(dir.resolve("public.raw")))));
        // ------------------------------------------------------------------------------------ when
        final var encapsulated = KEM.getInstance(ALGORITHM_ML_KEM).newEncapsulator(publicKey)
                .encapsulate();
        Files.write(dir.resolve("ciphertext"), encapsulated.encapsulation());
        go(dir, "decap");
        // ------------------------------------------------------------------------------------ then
        assertArrayEquals(encapsulated.key().getEncoded(),
                          Files.readAllBytes(dir.resolve("secret")));
    }

    /**
     * The JDK generates the key pair and decapsulates; Go encapsulates with the JDK's public key.
     */
    @DisplayName("ML-KEM: Go encapsulates, the JDK decapsulates")
    @Test
    void goEncapsulates_jdkDecapsulates(@TempDir final Path dir) throws Exception {
        // ----------------------------------------------------------------------------------- given
        final var keyPair = KeyPairGenerator.getInstance(ALGORITHM_ML_KEM_768).generateKeyPair();
        Files.write(dir.resolve("public.raw"),
                    strip(SPKI_PREFIX, keyPair.getPublic().getEncoded()));
        // ------------------------------------------------------------------------------------ when
        go(dir, "encap");
        final var secret = KEM.getInstance(ALGORITHM_ML_KEM).newDecapsulator(keyPair.getPrivate())
                .decapsulate(Files.readAllBytes(dir.resolve("ciphertext")));
        // ------------------------------------------------------------------------------------ then
        assertArrayEquals(Files.readAllBytes(dir.resolve("secret")), secret.getEncoded());
    }

    /**
     * Seeds cross over too: Go decapsulates with the JDK's seed, the JDK decapsulates with Go's.
     * The JDK writes its ML-KEM private keys in the seed-only PKCS #8 form.
     */
    @DisplayName("ML-KEM: seeds cross over between the JDK and Go")
    @Test
    void seedsCrossOver(@TempDir final Path dir) throws Exception {
        // ----------------------------------------------------------------------------------- given
        final var kem = KEM.getInstance(ALGORITHM_ML_KEM);
        // JDK seed -> Go decapsulates
        final var keyPair = KeyPairGenerator.getInstance(ALGORITHM_ML_KEM_768).generateKeyPair();
        Files.write(dir.resolve("seed.raw"),
                    strip(PKCS8_SEED_PREFIX, keyPair.getPrivate().getEncoded()));
        final var encapsulated = kem.newEncapsulator(keyPair.getPublic()).encapsulate();
        Files.write(dir.resolve("ciphertext"), encapsulated.encapsulation());
        // ------------------------------------------------------------------------------------ when
        go(dir, "decap");
        // ------------------------------------------------------------------------------------ then
        assertArrayEquals(encapsulated.key().getEncoded(),
                          Files.readAllBytes(dir.resolve("secret")));
        // ----------------------------------------------------------------------------------- given
        // Go seed -> JDK decapsulates
        go(dir, "keygen");
        go(dir, "encap");
        final var privateKey = KeyFactory.getInstance(ALGORITHM_ML_KEM).generatePrivate(
                new PKCS8EncodedKeySpec(
                        concat(PKCS8_SEED_PREFIX, Files.readAllBytes(dir.resolve("seed.raw")))));
        // ------------------------------------------------------------------------------------ when
        final var secret = kem.newDecapsulator(privateKey)
                .decapsulate(Files.readAllBytes(dir.resolve("ciphertext")));
        // ------------------------------------------------------------------------------------ then
        assertArrayEquals(Files.readAllBytes(dir.resolve("secret")), secret.getEncoded());
    }
}
