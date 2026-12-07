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

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.*;

/**
 * ML-KEM-768 between the JDK's built-in provider and .NET {@code System.Security.Cryptography} (10
 * or later).
 * <p>
 * The .NET side is {@code src/test/dotnet/MlKem.cs}, run as a file-based app. The test is skipped
 * where .NET has no ML-KEM (for example, macOS). Keys travel as DER: public keys as X.509
 * {@code SubjectPublicKeyInfo}, private keys as PKCS #8.
 */
@Tag("interop")
class DotNetMlKemInteropTest {

    private static final String ALGORITHM_ML_KEM = "ML-KEM";

    private static final String ALGORITHM_ML_KEM_768 = "ML-KEM-768";

    private static final Path SCRIPT =
            Path.of("src", "test", "dotnet", "MlKem.cs").toAbsolutePath();

    /**
     * Skips the tests unless {@code dotnet} runs and .NET supports ML-KEM on this platform.
     */
    @BeforeAll
    static void assumeDotNet() {
        final String supported;
        try {
            supported = run(Path.of("."), "dotnet", "run", SCRIPT.toString(), "--", "supported");
        } catch (final IOException | InterruptedException e) {
            assumeTrue(false, "dotnet not found: " + e);
            return;
        }
        assumeTrue(supported.strip().endsWith("True"),
                   "not supported on this platform: " + supported);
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

    /**
     * Runs {@link #SCRIPT} with {@code dotnet run}, passing the given command and directory; the
     * script reads and writes its files in that directory.
     */
    private static void dotnet(final Path dir, final String command)
            throws IOException, InterruptedException {
        run(dir, "dotnet", "run", SCRIPT.toString(), "--", command, dir.toString());
    }

    /**
     * .NET generates the key pair and decapsulates; the JDK encapsulates with .NET's public key.
     */
    @DisplayName("ML-KEM: the JDK encapsulates, .NET decapsulates")
    @Test
    void jdkEncapsulates_dotNetDecapsulates(@TempDir final Path dir) throws Exception {
        // ----------------------------------------------------------------------------------- given
        dotnet(dir, "keygen");
        final var publicKey = KeyFactory.getInstance(ALGORITHM_ML_KEM)
                .generatePublic(new X509EncodedKeySpec(
                        Files.readAllBytes(dir.resolve("public.der"))));
        // ------------------------------------------------------------------------------------ when
        final var encapsulated = KEM.getInstance(ALGORITHM_ML_KEM).newEncapsulator(publicKey)
                .encapsulate();
        Files.write(dir.resolve("ciphertext"), encapsulated.encapsulation());
        dotnet(dir, "decap");
        // ------------------------------------------------------------------------------------ then
        assertArrayEquals(encapsulated.key().getEncoded(),
                          Files.readAllBytes(dir.resolve("secret")));
    }

    /**
     * The JDK generates the key pair and decapsulates; .NET encapsulates with the JDK's public
     * key.
     */
    @DisplayName("ML-KEM: .NET encapsulates, the JDK decapsulates")
    @Test
    void dotNetEncapsulates_jdkDecapsulates(@TempDir final Path dir) throws Exception {
        // ----------------------------------------------------------------------------------- given
        final var keyPair = KeyPairGenerator.getInstance(ALGORITHM_ML_KEM_768).generateKeyPair();
        Files.write(dir.resolve("public.der"), keyPair.getPublic().getEncoded());
        // ------------------------------------------------------------------------------------ when
        dotnet(dir, "encap");
        final var secret = KEM.getInstance(ALGORITHM_ML_KEM).newDecapsulator(keyPair.getPrivate())
                .decapsulate(Files.readAllBytes(dir.resolve("ciphertext")));
        // ------------------------------------------------------------------------------------ then
        assertArrayEquals(Files.readAllBytes(dir.resolve("secret")), secret.getEncoded());
    }

    /**
     * Private keys cross over too: .NET decapsulates with a JDK-generated PKCS #8 key, the JDK
     * decapsulates with a .NET-generated one.
     */
    @DisplayName("ML-KEM: private keys cross over between the JDK and .NET")
    @Test
    void privateKeysCrossOver(@TempDir final Path dir) throws Exception {
        // ----------------------------------------------------------------------------------- given
        final var kem = KEM.getInstance(ALGORITHM_ML_KEM);
        // JDK private key -> .NET decapsulates
        final var keyPair = KeyPairGenerator.getInstance(ALGORITHM_ML_KEM_768).generateKeyPair();
        Files.write(dir.resolve("private.der"), keyPair.getPrivate().getEncoded());
        final var encapsulated = kem.newEncapsulator(keyPair.getPublic()).encapsulate();
        Files.write(dir.resolve("ciphertext"), encapsulated.encapsulation());
        // ------------------------------------------------------------------------------------ when
        dotnet(dir, "decap");
        // ------------------------------------------------------------------------------------ then
        assertArrayEquals(encapsulated.key().getEncoded(),
                          Files.readAllBytes(dir.resolve("secret")));
        // ----------------------------------------------------------------------------------- given
        // .NET private key -> JDK decapsulates
        dotnet(dir, "keygen");
        dotnet(dir, "encap");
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
