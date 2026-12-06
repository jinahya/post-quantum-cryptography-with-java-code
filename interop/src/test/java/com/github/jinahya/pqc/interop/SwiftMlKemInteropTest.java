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
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * ML-KEM-768 between the JDK's built-in provider and Apple CryptoKit (macOS 26 or later).
 * <p>
 * The Swift side is {@code src/test/swift/MLKEM.swift}, run as a script. CryptoKit exchanges raw
 * keys only: the 1184-byte encapsulation key and the 64-byte seed. The JDK takes DER, so this test
 * adds or removes the fixed DER headers itself (RFC 9935).
 */
@Tag("interop")
class SwiftMlKemInteropTest {

    private static final String ALGORITHM = "ML-KEM-768";

    private static final Path SCRIPT =
            Path.of("src", "test", "swift", "MLKEM.swift").toAbsolutePath();

    /**
     * {@code SubjectPublicKeyInfo} up to the 1184-byte key:
     * {@code SEQUENCE { SEQUENCE { id-alg-ml-kem-768 }, BIT STRING (0 unused bits) }}.
     */
    private static final byte[] SPKI_PREFIX = HexFormat.of().parseHex(
            "308204b2" + "300b" + "0609608648016503040402" + "038204a1" + "00");

    /**
     * PKCS #8 {@code OneAsymmetricKey} up to the 64-byte seed: {@code SEQUENCE { INTEGER 0,
     * SEQUENCE { id-alg-ml-kem-768 }, OCTET STRING { [0] seed } }}.
     */
    private static final byte[] PKCS8_SEED_PREFIX = HexFormat.of().parseHex(
            "3054" + "020100" + "300b" + "0609608648016503040402" + "0442" + "8040");

    @BeforeAll
    static void assumeSwift() {
        assumeTrue(System.getProperty("os.name").startsWith("Mac"), "macOS required");
        final var major = Integer.parseInt(System.getProperty("os.version").split("\\.")[0]);
        assumeTrue(major >= 26, "macOS 26 or later required");
        try {
            run(Path.of("."), "swift", "--version");
        } catch (final IOException | InterruptedException e) {
            assumeTrue(false, "swift not found: " + e);
        }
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

    private static void swift(final Path dir, final String command)
            throws IOException, InterruptedException {
        run(dir, "swift", SCRIPT.toString(), command, dir.toString());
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
     * CryptoKit generates the key pair and decapsulates; the JDK encapsulates with CryptoKit's
     * public key.
     */
    @DisplayName("ML-KEM: the JDK encapsulates, CryptoKit decapsulates")
    @Test
    void jdkEncapsulates_swiftDecapsulates(@TempDir final Path dir) throws Exception {
        // ----------------------------------------------------------------------------------- given
        swift(dir, "keygen");
        final var publicKey = KeyFactory.getInstance("ML-KEM").generatePublic(
                new X509EncodedKeySpec(
                        concat(SPKI_PREFIX, Files.readAllBytes(dir.resolve("public.raw")))));
        // ------------------------------------------------------------------------------------ when
        final var encapsulated = KEM.getInstance("ML-KEM").newEncapsulator(publicKey).encapsulate();
        Files.write(dir.resolve("ciphertext"), encapsulated.encapsulation());
        swift(dir, "decap");
        // ------------------------------------------------------------------------------------ then
        assertArrayEquals(encapsulated.key().getEncoded(),
                          Files.readAllBytes(dir.resolve("secret")));
    }

    /**
     * The JDK generates the key pair and decapsulates; CryptoKit encapsulates with the JDK's public
     * key.
     */
    @DisplayName("ML-KEM: CryptoKit encapsulates, the JDK decapsulates")
    @Test
    void swiftEncapsulates_jdkDecapsulates(@TempDir final Path dir) throws Exception {
        // ----------------------------------------------------------------------------------- given
        final var keyPair = KeyPairGenerator.getInstance(ALGORITHM).generateKeyPair();
        Files.write(dir.resolve("public.raw"),
                    strip(SPKI_PREFIX, keyPair.getPublic().getEncoded()));
        // ------------------------------------------------------------------------------------ when
        swift(dir, "encap");
        final var key = KEM.getInstance("ML-KEM").newDecapsulator(keyPair.getPrivate())
                .decapsulate(Files.readAllBytes(dir.resolve("ciphertext")));
        // ------------------------------------------------------------------------------------ then
        assertArrayEquals(Files.readAllBytes(dir.resolve("secret")), key.getEncoded());
    }

    /**
     * Seeds cross over too: CryptoKit decapsulates with the JDK's seed, the JDK decapsulates with
     * CryptoKit's. The JDK writes its ML-KEM private keys in the seed-only PKCS #8 form.
     */
    @DisplayName("ML-KEM: seeds cross over between the JDK and CryptoKit")
    @Test
    void seedsCrossOver(@TempDir final Path dir) throws Exception {
        // ----------------------------------------------------------------------------------- given
        final var kem = KEM.getInstance("ML-KEM");
        // JDK seed -> CryptoKit decapsulates
        final var keyPair = KeyPairGenerator.getInstance(ALGORITHM).generateKeyPair();
        Files.write(dir.resolve("seed.raw"),
                    strip(PKCS8_SEED_PREFIX, keyPair.getPrivate().getEncoded()));
        final var encapsulated = kem.newEncapsulator(keyPair.getPublic()).encapsulate();
        Files.write(dir.resolve("ciphertext"), encapsulated.encapsulation());
        // ------------------------------------------------------------------------------------ when
        swift(dir, "decap");
        // ------------------------------------------------------------------------------------ then
        assertArrayEquals(encapsulated.key().getEncoded(),
                          Files.readAllBytes(dir.resolve("secret")));
        // ----------------------------------------------------------------------------------- given
        // CryptoKit seed -> JDK decapsulates
        swift(dir, "keygen");
        swift(dir, "encap");
        final var privateKey = KeyFactory.getInstance("ML-KEM").generatePrivate(
                new PKCS8EncodedKeySpec(
                        concat(PKCS8_SEED_PREFIX, Files.readAllBytes(dir.resolve("seed.raw")))));
        // ------------------------------------------------------------------------------------ when
        final var key = kem.newDecapsulator(privateKey)
                .decapsulate(Files.readAllBytes(dir.resolve("ciphertext")));
        // ------------------------------------------------------------------------------------ then
        assertArrayEquals(Files.readAllBytes(dir.resolve("secret")), key.getEncoded());
    }
}
