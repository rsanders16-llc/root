// SPDX-License-Identifier: MPL-2.0
package org.rsanders16;

import com.onionnetworks.fec.FECCode;
import com.onionnetworks.fec.PureCode;
import com.onionnetworks.util.Buffer;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.generators.MGF1BytesGenerator;
import org.bouncycastle.crypto.params.MGFParameters;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import java.io.FileInputStream;
import java.io.IOException;
import java.net.ConnectException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.security.*;
import java.security.cert.CertificateException;

class FEC {
    public static final int BASE_PORT = 6816;
    private static final int MAX_NODES = 6;

    private static final int KEY_BYTES = 32;
    private static final int IV_BYTES = 12;
    private static final int GCM_TAG_BITS = 128;
    private static final int GCM_TAG_BYTES = GCM_TAG_BITS / 8;

    static {
        System.setProperty("leveldb.mmap", "false");

        if (Security.getProvider("BC") == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    public record EncodeResponse(int k,
                                 int n,
                                 int packetSize,
                                 byte[][] encodedKeys,
                                 int[] encodeIndex) {
    }

    public static EncodeResponse encode(
            final int k,
            final int n,
            final ByteBuffer plainTextUtf8) {
        try {
            final SecureRandom random = new SecureRandom();

            // 1. Generate ephemeral 256-bit key & 96-bit IV
            final byte[] aontKeyBytes = new byte[KEY_BYTES];
            final byte[] iv = new byte[IV_BYTES];
            random.nextBytes(aontKeyBytes);
            random.nextBytes(iv);

            final SecretKey secretKey = new SecretKeySpec(aontKeyBytes, "AES");
            final GCMParameterSpec gcmSpec = new GCMParameterSpec(GCM_TAG_BITS, iv);

            final Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding", "BC");
            cipher.init(Cipher.ENCRYPT_MODE, secretKey, gcmSpec);

            // 2. Calculate padded layout sizes for clean division by k
            final ByteBuffer inputSlice = plainTextUtf8.asReadOnlyBuffer();
            final int maxCiphertextLen = cipher.getOutputSize(inputSlice.remaining());
            final int rawLen = Integer.BYTES + IV_BYTES + maxCiphertextLen;
            final int totalLen = ((rawLen + KEY_BYTES + k - 1) / k) * k;
            final int dataLen = totalLen - KEY_BYTES;

            final ByteBuffer aontPayload = ByteBuffer.allocateDirect(totalLen);

            // 3. Write [4-byte ciphertextLen][12-byte IV][ciphertext] directly into data view
            final ByteBuffer dataView = aontPayload.slice(0, dataLen);
            dataView.position(Integer.BYTES);
            dataView.put(iv);

            final int ciphertextLen = cipher.doFinal(inputSlice, dataView);
            dataView.putInt(0, ciphertextLen);

            // 4. AONT FOLD in-place on direct buffers:
            //    Mask dataView with MGF1(keyBytes), then fold key via SHA-256(maskedData)
            dataView.clear();
            xorWithMgf1InPlace(dataView, aontKeyBytes);

            dataView.rewind();
            final ByteBuffer hash = sha256(dataView);

            final ByteBuffer foldedKeyView = aontPayload.slice(dataLen, KEY_BYTES);
            foldedKeyView.put(aontKeyBytes);
            foldedKeyView.flip();
            xorInPlace(foldedKeyView, hash);

            // 5. FEC ENCODE (transferring from direct payload into Onion FEC heap Buffers)
            final int packetSize = totalLen / k;
            final Buffer[] src = new Buffer[k];
            for (int i = 0; i < k; i++) {
                final byte[] chunk = new byte[packetSize];
                aontPayload.position(i * packetSize);
                aontPayload.get(chunk);
                src[i] = new Buffer(chunk);
            }

            final byte[][] encodedKeys = new byte[n][1];
            final Buffer[] encoded = new Buffer[n];
            final int[] encodeIndex = new int[n];
            for (int i = 0; i < n; i++) {
                encodedKeys[i] = new byte[]{(byte) i};
                encoded[i] = new Buffer(new byte[packetSize]);
                encodeIndex[i] = i;
            }

            final FECCode fecCode = new PureCode(k, n);
            fecCode.encode(src, encoded, encodeIndex);

            // 6. Distribute encoded packets to storage nodes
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
                for (int packetNumber = 0; packetNumber < n; packetNumber++) {
                    final byte[] packetBytes = encoded[packetNumber].getBytes();
                    final ByteBuffer requestBody = ByteBuffer.allocate(Integer.BYTES + packetBytes.length);
                    requestBody.putInt(packetNumber);
                    requestBody.put(packetBytes);

                    final int targetPort = keyPort(new byte[]{(byte) packetNumber});
                    final HttpRequest request = HttpRequest.newBuilder()
                            .uri(URI.create(String.format("https://localhost:%d/", targetPort)))
                            .header("Content-Type", "application/octet-stream")
                            .PUT(HttpRequest.BodyPublishers.ofByteArray(requestBody.array()))
                            .build();

                    try {
                        final HttpResponse<Void> response = client.send(request, HttpResponse.BodyHandlers.discarding());
                        if (response.statusCode() != 201) {
                            throw new IllegalStateException("Unexpected HTTP status: " + response.statusCode());
                        }
                    } catch (final ConnectException e) {
                        throw new IllegalStateException(e);
                    }
                }
            } catch (final IOException e) {
                throw new IllegalStateException("Failed to send encoded packets", e);
            } catch (final InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IllegalStateException("Interrupted while sending encoded packets", e);
            }

            return new EncodeResponse(k, n, packetSize, encodedKeys, encodeIndex);
        } catch (final Exception e) {
            throw new IllegalStateException("AONT-FEC encode failed", e);
        }
    }

    public record DecodeResponse(int[] receivedIndex, ByteBuffer decryptedUtf8) {
    }

    public static DecodeResponse decode(
            final int k,
            final int n,
            final int packetSize,
            final Buffer[] receivedPkts,
            final int[] receivedIndex) {
        try {
            // 1. FEC DECODE into direct payload buffer
            final FECCode fecCode = new PureCode(k, n);
            fecCode.decode(receivedPkts, receivedIndex);

            final int totalLen = k * packetSize;
            final ByteBuffer aontPayload = ByteBuffer.allocateDirect(totalLen);
            for (int i = 0; i < k; i++) {
                aontPayload.put(receivedPkts[i].getBytes());
            }
            aontPayload.flip();

            // 2. AONT UNFOLD in-place on direct buffers
            final int dataLen = totalLen - KEY_BYTES;
            final ByteBuffer maskedDataView = aontPayload.slice(0, dataLen);
            final ByteBuffer foldedKeyView = aontPayload.slice(dataLen, KEY_BYTES);

            // Recover key: key = foldedKey ^ SHA-256(maskedData)
            final ByteBuffer hash = sha256(maskedDataView);
            xorInPlace(foldedKeyView, hash);

            final byte[] keyBytes = new byte[KEY_BYTES];
            foldedKeyView.rewind();
            foldedKeyView.get(keyBytes);

            // Unmask data in-place: data = maskedData ^ MGF1(key)
            maskedDataView.rewind();
            xorWithMgf1InPlace(maskedDataView, keyBytes);

            // 3. Extract length, IV, and ciphertext slice, then decrypt into direct ByteBuffer
            maskedDataView.rewind();
            final int ciphertextLen = maskedDataView.getInt();
            if (ciphertextLen < GCM_TAG_BYTES || ciphertextLen > dataLen - Integer.BYTES - IV_BYTES) {
                throw new IllegalArgumentException("Invalid ciphertext length: " + ciphertextLen);
            }

            final byte[] iv = new byte[IV_BYTES];
            maskedDataView.get(iv);

            final ByteBuffer ciphertextView = maskedDataView.slice(maskedDataView.position(), ciphertextLen);

            final SecretKey secretKey = new SecretKeySpec(keyBytes, "AES");
            final GCMParameterSpec gcmSpec = new GCMParameterSpec(GCM_TAG_BITS, iv);

            final Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding", "BC");
            cipher.init(Cipher.DECRYPT_MODE, secretKey, gcmSpec);

            final ByteBuffer decryptedUtf8 = ByteBuffer.allocateDirect(cipher.getOutputSize(ciphertextLen));
            cipher.doFinal(ciphertextView, decryptedUtf8);
            decryptedUtf8.flip();

            return new DecodeResponse(receivedIndex, decryptedUtf8);
        } catch (final Exception e) {
            throw new IllegalStateException("AONT-FEC decode failed", e);
        }
    }

    public static int keyPort(final byte[] key) {
        if (key == null || key.length != 1) {
            throw new IllegalArgumentException("Key must be a single byte");
        }
        final int index = Byte.toUnsignedInt(key[0]);
        if (index >= MAX_NODES) {
            throw new IllegalArgumentException("Unsupported key index: " + index);
        }
        return BASE_PORT + index;
    }

    private static void xorWithMgf1InPlace(final ByteBuffer target, final byte[] seed) {
        final MGF1BytesGenerator mgf1 = new MGF1BytesGenerator(new SHA256Digest());
        mgf1.init(new MGFParameters(seed));

        final int totalBytes = target.remaining();
        final byte[] maskChunk = new byte[Math.min(4096, totalBytes)];
        int offset = target.position();
        int remaining = totalBytes;

        while (remaining > 0) {
            final int len = Math.min(maskChunk.length, remaining);
            mgf1.generateBytes(maskChunk, 0, len);
            for (int i = 0; i < len; i++) {
                target.put(offset + i, (byte) (target.get(offset + i) ^ maskChunk[i]));
            }
            offset += len;
            remaining -= len;
        }
    }

    private static ByteBuffer sha256(final ByteBuffer input) throws Exception {
        final MessageDigest digest = MessageDigest.getInstance("SHA-256", "BC");
        digest.update(input.asReadOnlyBuffer());
        final ByteBuffer out = ByteBuffer.allocateDirect(digest.getDigestLength());
        out.put(digest.digest());
        out.flip();
        return out;
    }

    private static void xorInPlace(final ByteBuffer target, final ByteBuffer mask) {
        if (target.remaining() != mask.remaining()) {
            throw new IllegalArgumentException("Buffer lengths must match for XOR");
        }
        final int len = target.remaining();
        final int targetStart = target.position();
        final int maskStart = mask.position();
        for (int i = 0; i < len; i++) {
            target.put(targetStart + i, (byte) (target.get(targetStart + i) ^ mask.get(maskStart + i)));
        }
    }
}
