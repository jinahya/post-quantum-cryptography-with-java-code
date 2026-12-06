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
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * ML-DSA-65 between the JDK's built-in provider and Apple CryptoKit (macOS 26 or later).
 * <p>
 * The Swift side is {@code src/test/swift/MLDSA.swift}, run as a script. CryptoKit exchanges raw
 * keys only: the 1952-byte public key and the 32-byte seed. The JDK takes DER, so this test adds or
 * removes the fixed DER headers itself (RFC 9881).
 */
@Tag("interop")
class SwiftMlDsaInteropTest {

    private static final String ALGORITHM = "ML-DSA-65";

    private static final Path SCRIPT =
            Path.of("src", "test", "swift", "MLDSA.swift").toAbsolutePath();

    private static final byte[] MESSAGE = "hello, world".getBytes(StandardCharsets.US_ASCII);

    /**
     * {@code SubjectPublicKeyInfo} up to the 1952-byte key:
     * {@code SEQUENCE { SEQUENCE { id-ml-dsa-65 }, BIT STRING (0 unused bits) }}.
     */
    private static final byte[] SPKI_PREFIX = HexFormat.of().parseHex(
            "308207b2" + "300b" + "0609608648016503040312" + "038207a1" + "00");

    /**
     * PKCS #8 {@code OneAsymmetricKey} up to the 32-byte seed: {@code SEQUENCE { INTEGER 0,
     * SEQUENCE { id-ml-dsa-65 }, OCTET STRING { [0] seed } }}.
     */
    private static final byte[] PKCS8_SEED_PREFIX = HexFormat.of().parseHex(
            "3034" + "020100" + "300b" + "0609608648016503040312" + "0422" + "8020");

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

    private static boolean jdkVerify(final Path dir) throws Exception {
        final var publicKey = KeyFactory.getInstance("ML-DSA").generatePublic(
                new X509EncodedKeySpec(
                        concat(SPKI_PREFIX, Files.readAllBytes(dir.resolve("public.raw")))));
        final var verifier = Signature.getInstance("ML-DSA");
        verifier.initVerify(publicKey);
        verifier.update(Files.readAllBytes(dir.resolve("message")));
        return verifier.verify(Files.readAllBytes(dir.resolve("signature")));
    }

    /**
     * CryptoKit generates the key and signs; the JDK verifies.
     */
    @DisplayName("ML-DSA: CryptoKit signs, the JDK verifies")
    @Test
    void swiftSigns_jdkVerifies(@TempDir final Path dir) throws Exception {
        // ----------------------------------------------------------------------------------- given
        Files.write(dir.resolve("message"), MESSAGE);
        swift(dir, "keygen");
        // ------------------------------------------------------------------------------------ when
        swift(dir, "sign");
        // ------------------------------------------------------------------------------------ then
        assertTrue(jdkVerify(dir));
    }

    /**
     * The JDK generates the key and signs; CryptoKit verifies.
     */
    @DisplayName("ML-DSA: the JDK signs, CryptoKit verifies")
    @Test
    void jdkSigns_swiftVerifies(@TempDir final Path dir) throws Exception {
        // ----------------------------------------------------------------------------------- given
        final var keyPair = KeyPairGenerator.getInstance(ALGORITHM).generateKeyPair();
        final var signer = Signature.getInstance("ML-DSA");
        signer.initSign(keyPair.getPrivate());
        signer.update(MESSAGE);
        Files.write(dir.resolve("message"), MESSAGE);
        Files.write(dir.resolve("public.raw"),
                    strip(SPKI_PREFIX, keyPair.getPublic().getEncoded()));
        // ------------------------------------------------------------------------------------ when
        Files.write(dir.resolve("signature"), signer.sign());
        // ------------------------------------------------------------------------------------ then
        swift(dir, "verify");
    }

    /**
     * Seeds cross over too: CryptoKit signs with the JDK's seed, the JDK signs with CryptoKit's.
     * The JDK writes its ML-DSA private keys in the seed-only PKCS #8 form.
     */
    @DisplayName("ML-DSA: seeds cross over between the JDK and CryptoKit")
    @Test
    void seedsCrossOver(@TempDir final Path dir) throws Exception {
        // ----------------------------------------------------------------------------------- given
        Files.write(dir.resolve("message"), MESSAGE);
        // JDK seed -> CryptoKit signs -> JDK verifies
        final var keyPair = KeyPairGenerator.getInstance(ALGORITHM).generateKeyPair();
        Files.write(dir.resolve("seed.raw"),
                    strip(PKCS8_SEED_PREFIX, keyPair.getPrivate().getEncoded()));
        Files.write(dir.resolve("public.raw"),
                    strip(SPKI_PREFIX, keyPair.getPublic().getEncoded()));
        // ------------------------------------------------------------------------------------ when
        swift(dir, "sign");
        // ------------------------------------------------------------------------------------ then
        assertTrue(jdkVerify(dir));
        // ----------------------------------------------------------------------------------- given
        // CryptoKit seed -> JDK signs -> CryptoKit verifies
        swift(dir, "keygen");
        final var privateKey = KeyFactory.getInstance("ML-DSA").generatePrivate(
                new PKCS8EncodedKeySpec(
                        concat(PKCS8_SEED_PREFIX, Files.readAllBytes(dir.resolve("seed.raw")))));
        // ------------------------------------------------------------------------------------ when
        final var signer = Signature.getInstance("ML-DSA");
        signer.initSign(privateKey);
        signer.update(MESSAGE);
        Files.write(dir.resolve("signature"), signer.sign());
        // ------------------------------------------------------------------------------------ then
        swift(dir, "verify");
    }
}
