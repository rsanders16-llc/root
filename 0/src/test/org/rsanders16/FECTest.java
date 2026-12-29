// SPDX-License-Identifier: MPL-2.0
package org.rsanders16;

import com.onionnetworks.util.Buffer;
import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;
import org.iq80.leveldb.DB;
import org.iq80.leveldb.DBFactory;
import org.iq80.leveldb.Options;
import org.iq80.leveldb.impl.Iq80DBFactory;
import org.junit.After;
import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.*;
import java.security.cert.CertificateException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.stream.Stream;

public class FECTest {

    private static final int N = 6;

    static {
        // Must execute before Iq80DBFactory is loaded by the classloader
        System.setProperty("leveldb.mmap", "false");
    }

    @Before
    @After
    public void cleanupDataDirs() throws IOException {
        for (int i = 0; i < N; i++) {
            final Path dbDir = Path.of(String.format("%d.data", FEC.BASE_PORT + i));
            if (Files.exists(dbDir)) {
                try (final Stream<Path> walk = Files.walk(dbDir)) {
                    walk.sorted(Comparator.reverseOrder())
                            .map(Path::toFile)
                            .forEach(f -> {
                                if (!f.delete()) {
                                    throw new IllegalStateException();
                                }
                            });
                }
            }
        }
    }


    @Test
    public void test() {
        final ExecutorService executor = Executors.newVirtualThreadPerTaskExecutor();

        final int k = 4;
        final int backlog = Math.toIntExact(Math.round(N * Math.E));
        final HttpServer[] servers = new HttpServer[N];

        try {
            for (int i = 0; i < N; i++) {
                final int port = FEC.BASE_PORT + i;


                final KeyStore ks;
                try {
                    ks = KeyStore.getInstance("PKCS12");
                } catch (final KeyStoreException e) {
                    throw new IllegalStateException(e);
                }

                try (final FileInputStream fis = new FileInputStream(String.format("%d.keystore.p12", port))) {
                    ks.load(fis, "password".toCharArray());
                } catch (final CertificateException | NoSuchAlgorithmException e) {
                    throw new IllegalStateException(e);
                }

                final KeyManagerFactory kmf;
                try {
                    kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
                } catch (final NoSuchAlgorithmException e) {
                    throw new IllegalStateException(e);
                }

                try {
                    kmf.init(ks, "password".toCharArray());
                } catch (final KeyStoreException | NoSuchAlgorithmException | UnrecoverableKeyException e) {
                    throw new IllegalStateException(e);
                }

                final SSLContext sslContext;
                try {
                    sslContext = SSLContext.getInstance("TLS");
                } catch (final NoSuchAlgorithmException e) {
                    throw new IllegalStateException(e);
                }

                try {
                    sslContext.init(kmf.getKeyManagers(), null, null);
                } catch (final KeyManagementException e) {
                    throw new IllegalStateException(e);
                }

                final HttpsServer server = HttpsServer.create(new InetSocketAddress(port), backlog);
                server.setHttpsConfigurator(new HttpsConfigurator(sslContext));

                servers[i] = server;

                final Options options = new Options().createIfMissing(true);
                final DBFactory factory = new Iq80DBFactory();
                final File dbDir = new File(String.format("%d.data", port));

                servers[i].createContext("/", exchange -> {
                    try (exchange) {
                        final String method = exchange.getRequestMethod();
                        if ("GET".equalsIgnoreCase(method)) {
                            try (final DB db = factory.open(dbDir, options)) {
                                final String query = exchange.getRequestURI().getQuery();
                                final int packetNumber = Integer.parseInt(query.substring(query.indexOf('=') + 1));
                                final byte[] key = new byte[]{(byte) packetNumber};

                                // Simulate data loss on two nodes (ports 6816 and 6818)
                                if (port == 6816 || port == 6818) {
                                    db.delete(key);
                                }

                                final byte[] packet = db.get(key);
                                if (packet == null) {
                                    exchange.sendResponseHeaders(404, -1);
                                } else {
                                    exchange.getResponseHeaders().set("Content-Type", "application/octet-stream");
                                    exchange.sendResponseHeaders(200, packet.length);
                                    try (final OutputStream os = exchange.getResponseBody()) {
                                        os.write(packet);
                                    }
                                }
                            }
                        } else if ("PUT".equalsIgnoreCase(method)) {
                            try (final DB db = factory.open(dbDir, options)) {
                                final byte[] requestBodyBytes = exchange.getRequestBody().readAllBytes();
                                final ByteBuffer buffer = ByteBuffer.wrap(requestBodyBytes);
                                final int packetNumber = buffer.getInt();
                                final byte[] key = new byte[]{(byte) packetNumber};

                                // Read only the remaining payload bytes after the 4-byte packetNumber header
                                final byte[] packet = new byte[buffer.remaining()];
                                buffer.get(packet);

                                db.put(key, packet);
                            }
                            exchange.sendResponseHeaders(201, -1);
                        } else {
                            exchange.sendResponseHeaders(405, -1);
                        }
                    }
                });

                servers[i].setExecutor(executor);
                servers[i].start();
                System.out.printf("HTTPS server running at https://localhost:%d%n", port);
            }

            final String plainText = "Hello World!";
            final byte[] utf8Bytes = plainText.getBytes(StandardCharsets.UTF_8);

            final ByteBuffer inputBuffer = ByteBuffer.allocateDirect(utf8Bytes.length);
            inputBuffer.put(utf8Bytes).flip();

            final FEC.EncodeResponse encodeResponse = FEC.encode(k, N, inputBuffer);

            final List<Integer> receivedIndexList = new ArrayList<>();
            final List<Buffer> receivedPktsList = new ArrayList<>();

            final KeyStore trustStore;
            try {
                trustStore = KeyStore.getInstance("PKCS12");
            } catch (final KeyStoreException e) {
                throw new IllegalStateException(e);
            }

            try (final FileInputStream fis = new FileInputStream("truststore.p12")) {
                try {
                    trustStore.load(fis, "password".toCharArray());
                } catch (final NoSuchAlgorithmException | CertificateException e) {
                    throw new IllegalStateException(e);
                }
            }

            final TrustManagerFactory tmf;
            try {
                tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            } catch (final NoSuchAlgorithmException e) {
                throw new IllegalStateException(e);
            }

            try {
                tmf.init(trustStore);
            } catch (final KeyStoreException e) {
                throw new IllegalStateException(e);
            }

            final SSLContext sslContext;
            try {
                sslContext = SSLContext.getInstance("TLS");
            } catch (final NoSuchAlgorithmException e) {
                throw new IllegalStateException(e);
            }

            try {
                sslContext.init(null, tmf.getTrustManagers(), null);
            } catch (final KeyManagementException e) {
                throw new IllegalStateException();
            }

            try (final HttpClient client = HttpClient.newBuilder().sslContext(sslContext).build()) {
                for (int packetNumber = 0; packetNumber < N; packetNumber++) {
                    final int targetPort = FEC.keyPort(new byte[]{(byte) packetNumber});
                    final HttpRequest request = HttpRequest.newBuilder()
                            .uri(URI.create(String.format("https://localhost:%d/?packetNumber=%d", targetPort, packetNumber)))
                            .GET()
                            .build();

                    final HttpResponse<byte[]> response = client.send(request, HttpResponse.BodyHandlers.ofByteArray());
                    if (response.statusCode() == 200) {
                        receivedIndexList.add(packetNumber);
                        receivedPktsList.add(new Buffer(response.body()));
                    }
                }
            }

            final int[] receivedIndex = receivedIndexList.stream()
                    .mapToInt(Integer::intValue)
                    .toArray();
            final Buffer[] receivedPkts = receivedPktsList.toArray(new Buffer[0]);

            // Ports 6816 (index 0) and 6818 (index 2) dropped their packets, leaving {1, 3, 4, 5}
            Assert.assertArrayEquals(new int[]{1, 3, 4, 5}, receivedIndex);

            final FEC.DecodeResponse decodeResponse = FEC.decode(
                    encodeResponse.k(),
                    encodeResponse.n(),
                    encodeResponse.packetSize(),
                    receivedPkts,
                    receivedIndex);

            Assert.assertTrue(decodeResponse.decryptedUtf8().isDirect());

            final ByteBuffer resultBuf = decodeResponse.decryptedUtf8();
            final byte[] decodedBytes = new byte[resultBuf.remaining()];
            resultBuf.get(decodedBytes);

            Assert.assertEquals(plainText, new String(decodedBytes, StandardCharsets.UTF_8));
        } catch (final IOException e) {
            throw new IllegalStateException("Test I/O failure", e);
        } catch (final InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("Test interrupted", e);
        } finally {
            for (final HttpServer server : servers) {
                if (server != null) {
                    server.stop(0);
                }
            }
            executor.shutdownNow();
        }
    }
}
