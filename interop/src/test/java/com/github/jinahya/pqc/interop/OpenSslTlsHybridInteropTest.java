package com.github.jinahya.pqc.interop;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManagerFactory;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.cert.CertificateFactory;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * TLS 1.3 hybrid key exchange (RFC 10024) between the JDK's SunJSSE (JDK 27 or later) and the
 * {@code openssl} command (3.5 or later).
 * <p>
 * Each side offers exactly one named group, so a completed handshake means that group was
 * negotiated. The server certificate is an ordinary ECDSA P-256 certificate: only the key exchange
 * is post-quantum here.
 */
@Tag("interop")
class OpenSslTlsHybridInteropTest {

    private static final char[] PASSWORD = "changeit".toCharArray();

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
        process.getOutputStream().close(); // no input; s_client exits after the handshake
        final var output = new String(process.getInputStream().readAllBytes(),
                                      StandardCharsets.UTF_8);
        assertTrue(process.waitFor(30, TimeUnit.SECONDS),
                   "timed out: " + String.join(" ", command));
        assertEquals(0, process.exitValue(), () -> String.join(" ", command) + "\n" + output);
        return output;
    }

    /**
     * Writes a self-signed ECDSA P-256 certificate for {@code localhost} as {@code cert.pem} and
     * {@code key.pem}, and the same pair as a PKCS #12 key store, {@code server.p12}.
     */
    private static void certificate(final Path dir) throws IOException, InterruptedException {
        run(dir, "openssl", "req", "-x509", "-newkey", "ec",
            "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
            "-keyout", "key.pem", "-out", "cert.pem", "-days", "1",
            "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost");
        run(dir, "openssl", "pkcs12", "-export", "-in", "cert.pem", "-inkey", "key.pem",
            "-out", "server.p12", "-passout", "pass:" + new String(PASSWORD));
    }

    private static int freePort() throws IOException {
        try (var socket = new ServerSocket(0)) {
            return socket.getLocalPort();
        }
    }

    /**
     * The JDK connects to {@code openssl s_server}.
     */
    @DisplayName("TLS 1.3 hybrid: JDK client, OpenSSL server")
    @ParameterizedTest
    @ValueSource(strings = {"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"})
    void jdkClient_openSslServer(final String group, @TempDir final Path dir) throws Exception {
        // ----------------------------------------------------------------------------------- given
        certificate(dir);
        final var port = freePort();
        final var server = new ProcessBuilder(
                "openssl", "s_server", "-accept", Integer.toString(port),
                "-cert", "cert.pem", "-key", "key.pem",
                "-tls1_3", "-groups", group, "-www", "-naccept", "1")
                .directory(dir.toFile())
                .redirectErrorStream(true)
                .start();
        try {
            final var reader = new BufferedReader(new InputStreamReader(server.getInputStream(),
                                                                        StandardCharsets.UTF_8));
            for (String line; (line = reader.readLine()) != null && !line.equals("ACCEPT"); ) {
                // wait until the server listens
            }
            final var trustStore = KeyStore.getInstance("PKCS12");
            trustStore.load(null, null);
            try (var in = Files.newInputStream(dir.resolve("cert.pem"))) {
                trustStore.setCertificateEntry(
                        "localhost",
                        CertificateFactory.getInstance("X.509").generateCertificate(in));
            }
            final var trustManagerFactory =
                    TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            trustManagerFactory.init(trustStore);
            final var context = SSLContext.getInstance("TLSv1.3");
            context.init(null, trustManagerFactory.getTrustManagers(), null);
            try (var socket = (SSLSocket) context.getSocketFactory()
                    .createSocket("localhost", port)) {
                final var parameters = socket.getSSLParameters();
                parameters.setProtocols(new String[] {"TLSv1.3"});
                parameters.setNamedGroups(new String[] {group});
                socket.setSSLParameters(parameters);
                // ---------------------------------------------------------------------------- when
                socket.startHandshake();
                // ---------------------------------------------------------------------------- then
                assertEquals("TLSv1.3", socket.getSession().getProtocol());
                socket.getOutputStream()
                        .write("GET / HTTP/1.0\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
                socket.getOutputStream().flush();
                final var response = new String(socket.getInputStream().readAllBytes(),
                                                StandardCharsets.UTF_8);
                assertTrue(response.startsWith("HTTP/1.0 200"), response);
            }
            assertTrue(server.waitFor(30, TimeUnit.SECONDS));
        } finally {
            server.destroy();
        }
    }

    /**
     * {@code openssl s_client} connects to the JDK.
     */
    @DisplayName("TLS 1.3 hybrid: OpenSSL client, JDK server")
    @ParameterizedTest
    @ValueSource(strings = {"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"})
    void openSslClient_jdkServer(final String group, @TempDir final Path dir) throws Exception {
        // ----------------------------------------------------------------------------------- given
        certificate(dir);
        final var keyStore = KeyStore.getInstance("PKCS12");
        try (var in = Files.newInputStream(dir.resolve("server.p12"))) {
            keyStore.load(in, PASSWORD);
        }
        final var keyManagerFactory =
                KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        keyManagerFactory.init(keyStore, PASSWORD);
        final var context = SSLContext.getInstance("TLSv1.3");
        context.init(keyManagerFactory.getKeyManagers(), null, null);
        try (var serverSocket = (SSLServerSocket) context.getServerSocketFactory()
                .createServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            final var parameters = serverSocket.getSSLParameters();
            parameters.setProtocols(new String[] {"TLSv1.3"});
            parameters.setNamedGroups(new String[] {group});
            serverSocket.setSSLParameters(parameters);
            final var accepted = CompletableFuture.runAsync(() -> {
                try (var socket = (SSLSocket) serverSocket.accept()) {
                    socket.startHandshake();
                    socket.getInputStream().readAllBytes(); // until the client closes
                } catch (final IOException e) {
                    throw new RuntimeException(e);
                }
            });
            // -------------------------------------------------------------------------------- when
            final var output = run(dir, "openssl", "s_client", "-connect",
                                   "localhost:" + serverSocket.getLocalPort(),
                                   "-tls1_3", "-groups", group, "-CAfile", "cert.pem", "-brief");
            // -------------------------------------------------------------------------------- then
            assertTrue(output.contains("Verification: OK"), output);
            assertTrue(output.contains("Negotiated TLS1.3 group: " + group), output);
            accepted.get(30, TimeUnit.SECONDS);
        }
    }
}
