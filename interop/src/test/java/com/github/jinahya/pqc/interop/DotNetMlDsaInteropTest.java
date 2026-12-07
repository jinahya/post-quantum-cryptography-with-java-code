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

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.*;

/**
 * ML-DSA-65 between the JDK's built-in provider and .NET {@code System.Security.Cryptography} (10
 * or later).
 * <p>
 * The .NET side is {@code src/test/dotnet/MlDsa.cs}, run as a file-based app. The test is skipped
 * where .NET has no ML-DSA (for example, macOS). Keys travel as DER: public keys as X.509
 * {@code SubjectPublicKeyInfo}, private keys as PKCS #8.
 */
@Tag("interop")
class DotNetMlDsaInteropTest {

    private static final String ALGORITHM_ML_DSA = "ML-DSA";

    private static final String ALGORITHM_ML_DSA_65 = "ML-DSA-65";

    private static final Path SCRIPT =
            Path.of("src", "test", "dotnet", "MlDsa.cs").toAbsolutePath();

    private static final byte[] MESSAGE = "hello, world".getBytes(StandardCharsets.US_ASCII);

    /**
     * Skips the tests unless {@code dotnet} runs and .NET supports ML-DSA on this platform.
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
     * .NET generates the key and signs; the JDK verifies.
     */
    @DisplayName("ML-DSA: .NET signs, the JDK verifies")
    @Test
    void dotNetSigns_jdkVerifies(@TempDir final Path dir) throws Exception {
        // ----------------------------------------------------------------------------------- given
        Files.write(dir.resolve("message"), MESSAGE);
        dotnet(dir, "keygen");
        // ------------------------------------------------------------------------------------ when
        dotnet(dir, "sign");
        // ------------------------------------------------------------------------------------ then
        assertTrue(jdkVerify(dir));
    }

    /**
     * The JDK generates the key and signs; .NET verifies.
     */
    @DisplayName("ML-DSA: the JDK signs, .NET verifies")
    @Test
    void jdkSigns_dotNetVerifies(@TempDir final Path dir) throws Exception {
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
        dotnet(dir, "verify");
    }

    /**
     * Private keys cross over too: .NET signs with a JDK-generated PKCS #8 key, the JDK signs with
     * a .NET-generated one.
     */
    @DisplayName("ML-DSA: private keys cross over between the JDK and .NET")
    @Test
    void privateKeysCrossOver(@TempDir final Path dir) throws Exception {
        // ----------------------------------------------------------------------------------- given
        Files.write(dir.resolve("message"), MESSAGE);
        // JDK private key -> .NET signs -> JDK verifies
        final var keyPair = KeyPairGenerator.getInstance(ALGORITHM_ML_DSA_65).generateKeyPair();
        Files.write(dir.resolve("private.der"), keyPair.getPrivate().getEncoded());
        Files.write(dir.resolve("public.der"), keyPair.getPublic().getEncoded());
        // ------------------------------------------------------------------------------------ when
        dotnet(dir, "sign");
        // ------------------------------------------------------------------------------------ then
        assertTrue(jdkVerify(dir));
        // ----------------------------------------------------------------------------------- given
        // .NET private key -> JDK signs -> .NET verifies
        dotnet(dir, "keygen");
        final var privateKey = KeyFactory.getInstance(ALGORITHM_ML_DSA)
                .generatePrivate(new PKCS8EncodedKeySpec(
                        Files.readAllBytes(dir.resolve("private.der"))));
        // ------------------------------------------------------------------------------------ when
        final var signer = Signature.getInstance(ALGORITHM_ML_DSA);
        signer.initSign(privateKey);
        signer.update(MESSAGE);
        Files.write(dir.resolve("signature"), signer.sign());
        // ------------------------------------------------------------------------------------ then
        dotnet(dir, "verify");
    }
}
