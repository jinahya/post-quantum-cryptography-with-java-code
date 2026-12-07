package com.github.jinahya.javax_.net.ssl;

import org.junit.jupiter.api.*;
import org.junit.jupiter.api.io.*;
import org.junit.jupiter.params.*;
import org.junit.jupiter.params.provider.*;

import javax.net.ssl.*;
import java.io.*;
import java.net.*;
import java.nio.file.*;
import java.security.*;
import java.util.concurrent.*;

import static org.junit.jupiter.api.Assertions.*;

/**
 * TLS 1.3 key exchange groups with the JDK's {@link javax.net.ssl.SSLParameters}: classical groups,
 * hybrid ML-KEM groups (JEP 527), and what happens when the two sides share no group.
 */
class SSLParametersTest {

    private static final String ALGORITHM_PKIX = "PKIX";

    private static final String PROTOCOL_TLS_V1_3 = "TLSv1.3";

    // ---------------------------------------------------------------------------------------------

    private static final char[] PASSWORD = "changeit".toCharArray();

    @TempDir
    private static Path tempDir;

    private static Path keyStorePath;

    /**
     * Generates the server's key pair and a self-signed certificate (EC P-256) with the JDK's
     * keytool. The client trusts this certificate directly.
     */
    @BeforeAll
    static void generateKeyStore() throws IOException, InterruptedException {
        keyStorePath = tempDir.resolve("server.p12");
        final var keytool = Path.of(System.getProperty("java.home"), "bin", "keytool").toString();
        final var process = new ProcessBuilder(
                keytool, "-genkeypair",
                "-alias", "server",
                "-keyalg", "EC", "-groupname", "secp256r1",
                "-dname", "CN=localhost",
                "-validity", "1",
                "-storetype", "PKCS12",
                "-keystore", keyStorePath.toString(),
                "-storepass", new String(PASSWORD)
        ).inheritIO().start();
        assertEquals(0, process.waitFor());
    }

    /**
     * Returns one context for both sides: the key manager for the server, the trust manager for the
     * client.
     */
    private static SSLContext sslContext() throws GeneralSecurityException, IOException {
        final var keyStore = KeyStore.getInstance(keyStorePath.toFile(), PASSWORD);
        final var keyManagerFactory = KeyManagerFactory.getInstance(ALGORITHM_PKIX);
        keyManagerFactory.init(keyStore, PASSWORD);
        final var trustManagerFactory = TrustManagerFactory.getInstance(ALGORITHM_PKIX);
        trustManagerFactory.init(keyStore);
        final var context = SSLContext.getInstance(PROTOCOL_TLS_V1_3);
        context.init(
                keyManagerFactory.getKeyManagers(),
                trustManagerFactory.getTrustManagers(),
                null
        );
        return context;
    }

    /**
     * Limits the given parameters to TLS 1.3 and to the given key exchange group only, and returns
     * them.
     */
    private static SSLParameters parameters(final SSLParameters parameters,
                                            final String namedGroup) {
        parameters.setProtocols(new String[] {PROTOCOL_TLS_V1_3});
        parameters.setNamedGroups(new String[] {namedGroup});
        return parameters;
    }

    /**
     * Runs a TLS 1.3 handshake over the loopback interface. The server accepts on another thread.
     */
    private static void handshake(final String serverNamedGroup, final String clientNamedGroup)
            throws Exception {
        final var context = sslContext();
        try (var server = (SSLServerSocket) context.getServerSocketFactory()
                .createServerSocket(0, 1, InetAddress.getLoopbackAddress());
             var executor = Executors.newSingleThreadExecutor()) {
            server.setSSLParameters(parameters(server.getSSLParameters(), serverNamedGroup));
            final var serverSide = executor.submit(() -> {
                try (var socket = (SSLSocket) server.accept()) {
                    socket.startHandshake();
                }
                return null;
            });
            try (var client = (SSLSocket) context.getSocketFactory()
                    .createSocket(InetAddress.getLoopbackAddress(), server.getLocalPort())) {
                client.setSSLParameters(parameters(client.getSSLParameters(), clientNamedGroup));
                client.startHandshake();
                assertEquals(PROTOCOL_TLS_V1_3, client.getSession().getProtocol());
            }
            try {
                serverSide.get();
            } catch (final ExecutionException ee) {
                throw (Exception) ee.getCause();
            }
        }
    }

    /**
     * The classical key exchange groups, which hybrid groups replace. Both sides allow only the
     * given group, so a successful handshake means the group was used.
     */
    @DisplayName("TLS 1.3: classical key exchange groups")
    @CsvSource({
            "x25519",
            "secp256r1",
            "secp384r1",
            "ffdhe2048"
    })
    @ParameterizedTest
    void classical(final String namedGroup) throws Exception {
        // ------------------------------------------------------------------------------ when, then
        handshake(namedGroup, namedGroup);
    }

    /**
     * The hybrid groups (JDK 27, JEP 527). Each combines a classical ECDHE share with an ML-KEM
     * share; the key is safe as long as either one holds.
     */
    @DisplayName("TLS 1.3: hybrid ML-KEM key exchange groups (JEP 527)")
    @CsvSource({
            "X25519MLKEM768",
            "SecP256r1MLKEM768",
            "SecP384r1MLKEM1024"
    })
    @ParameterizedTest
    void hybrid(final String namedGroup) throws Exception {
        // ------------------------------------------------------------------------------ when, then
        handshake(namedGroup, namedGroup);
    }

    /**
     * A server that allows only a hybrid group rejects a client that offers only a classical one.
     * <p>
     * The JDK ends the handshake with a fatal alert; the exact exception type (here an
     * SSLProtocolException for an unexpected_message alert) is up to the implementation, so this
     * checks only for an SSLException.
     */
    @DisplayName("TLS 1.3: a hybrid-only server rejects a classical client")
    @Test
    void hybridOnlyServerRejectsClassicalClient() {
        // ------------------------------------------------------------------------------ when, then
        assertThrows(SSLException.class, () -> handshake("X25519MLKEM768", "x25519"));
    }
}
