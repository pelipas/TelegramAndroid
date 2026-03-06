package org.telegram.messenger.secure;

import android.util.Base64;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import org.telegram.messenger.Utilities;

import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.interfaces.RSAPrivateCrtKey;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.RSAPrivateCrtKeySpec;
import java.security.spec.RSAPublicKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Locale;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import javax.crypto.spec.SecretKeySpec;

public final class SecureCrypto {

    private static final OAEPParameterSpec OAEP_SHA256_SPEC = new OAEPParameterSpec(
            "SHA-256",
            "MGF1",
            MGF1ParameterSpec.SHA256,
            PSource.PSpecified.DEFAULT
    );

    private static final int RSA_KEY_BITS = 2048;
    private static final int AES_KEY_BYTES = 32;
    private static final int GCM_IV_BYTES = 12;
    private static final int GCM_TAG_BYTES = 16;

    public static final class NormalizedKey {
        @NonNull
        public final String pem;
        @NonNull
        public final String fingerprint;

        public NormalizedKey(@NonNull String pem, @NonNull String fingerprint) {
            this.pem = pem;
            this.fingerprint = fingerprint;
        }
    }

    private SecureCrypto() {
    }

    @Nullable
    private static byte[] extractPemBlock(@NonNull byte[] input, @NonNull String begin, @NonNull String end) {
        String text = new String(input, StandardCharsets.US_ASCII);
        int start = text.indexOf(begin);
        if (start < 0) {
            return null;
        }
        start += begin.length();
        int finish = text.indexOf(end, start);
        if (finish < 0) {
            return null;
        }
        String body = text.substring(start, finish).replaceAll("\\s", "");
        if (body.isEmpty()) {
            return null;
        }
        try {
            return Base64.decode(body, Base64.DEFAULT);
        } catch (Throwable ignore) {
            return null;
        }
    }

    @NonNull
    private static String toPem(@NonNull String marker, @NonNull byte[] der) {
        String base64 = Base64.encodeToString(der, Base64.NO_WRAP);
        StringBuilder builder = new StringBuilder();
        builder.append("-----BEGIN ").append(marker).append("-----\n");
        for (int i = 0; i < base64.length(); i += 64) {
            int end = Math.min(i + 64, base64.length());
            builder.append(base64, i, end).append('\n');
        }
        builder.append("-----END ").append(marker).append("-----\n");
        return builder.toString();
    }

    @Nullable
    private static PublicKey parsePkcs1PublicKey(@NonNull byte[] der) throws Exception {
        DerReader reader = new DerReader(der);
        reader.readTag(0x30);
        int sequenceLength = reader.readLength();
        int sequenceEnd = reader.position() + sequenceLength;
        BigInteger modulus = reader.readInteger();
        BigInteger exponent = reader.readInteger();
        if (reader.position() != sequenceEnd) {
            return null;
        }
        KeyFactory keyFactory = KeyFactory.getInstance("RSA");
        return keyFactory.generatePublic(new RSAPublicKeySpec(modulus, exponent));
    }

    @Nullable
    private static PrivateKey parsePkcs1PrivateKey(@NonNull byte[] der) throws Exception {
        DerReader reader = new DerReader(der);
        reader.readTag(0x30);
        int sequenceLength = reader.readLength();
        int sequenceEnd = reader.position() + sequenceLength;
        reader.readInteger(); // version
        BigInteger modulus = reader.readInteger();
        BigInteger publicExponent = reader.readInteger();
        BigInteger privateExponent = reader.readInteger();
        BigInteger primeP = reader.readInteger();
        BigInteger primeQ = reader.readInteger();
        BigInteger expP = reader.readInteger();
        BigInteger expQ = reader.readInteger();
        BigInteger crtCoefficient = reader.readInteger();
        if (reader.position() != sequenceEnd) {
            return null;
        }
        KeyFactory keyFactory = KeyFactory.getInstance("RSA");
        return keyFactory.generatePrivate(new RSAPrivateCrtKeySpec(
                modulus,
                publicExponent,
                privateExponent,
                primeP,
                primeQ,
                expP,
                expQ,
                crtCoefficient
        ));
    }

    @Nullable
    private static PublicKey parsePublicKey(@NonNull byte[] serialized) {
        try {
            byte[] x509 = extractPemBlock(serialized, "-----BEGIN PUBLIC KEY-----", "-----END PUBLIC KEY-----");
            if (x509 != null) {
                return KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(x509));
            }
            byte[] pkcs1 = extractPemBlock(serialized, "-----BEGIN RSA PUBLIC KEY-----", "-----END RSA PUBLIC KEY-----");
            if (pkcs1 != null) {
                return parsePkcs1PublicKey(pkcs1);
            }
            try {
                return KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(serialized));
            } catch (Throwable ignore) {
                return parsePkcs1PublicKey(serialized);
            }
        } catch (Throwable ignore) {
            return null;
        }
    }

    @Nullable
    private static PrivateKey parsePrivateKey(@NonNull byte[] serialized) {
        try {
            byte[] pkcs8 = extractPemBlock(serialized, "-----BEGIN PRIVATE KEY-----", "-----END PRIVATE KEY-----");
            if (pkcs8 != null) {
                return KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(pkcs8));
            }
            byte[] pkcs1 = extractPemBlock(serialized, "-----BEGIN RSA PRIVATE KEY-----", "-----END RSA PRIVATE KEY-----");
            if (pkcs1 != null) {
                return parsePkcs1PrivateKey(pkcs1);
            }
            try {
                return KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(serialized));
            } catch (Throwable ignore) {
                return parsePkcs1PrivateKey(serialized);
            }
        } catch (Throwable ignore) {
            return null;
        }
    }

    private static boolean isRsa2048(@Nullable PublicKey key) {
        return key instanceof RSAPublicKey && ((RSAPublicKey) key).getModulus().bitLength() == RSA_KEY_BITS;
    }

    private static boolean isRsa2048(@Nullable PrivateKey key) {
        return key instanceof RSAPrivateKey && ((RSAPrivateKey) key).getModulus().bitLength() == RSA_KEY_BITS;
    }

    @Nullable
    private static PublicKey derivePublicKey(@NonNull PrivateKey privateKey) {
        try {
            RSAPrivateCrtKey rsaPrivate = (RSAPrivateCrtKey) privateKey;
            RSAPublicKeySpec spec = new RSAPublicKeySpec(rsaPrivate.getModulus(), rsaPrivate.getPublicExponent());
            return KeyFactory.getInstance("RSA").generatePublic(spec);
        } catch (Throwable ignore) {
            return null;
        }
    }

    @NonNull
    private static String fingerprint(@NonNull PublicKey key) {
        return Utilities.bytesToHex(Utilities.computeSHA256(key.getEncoded())).toLowerCase(Locale.US);
    }

    @Nullable
    public static NormalizedKey normalizePublicKeyRsa2048(@NonNull byte[] serialized) {
        PublicKey key = parsePublicKey(serialized);
        if (!isRsa2048(key)) {
            return null;
        }
        return new NormalizedKey(toPem("PUBLIC KEY", key.getEncoded()), fingerprint(key));
    }

    @Nullable
    public static NormalizedKey normalizePrivateKeyRsa2048(@NonNull byte[] serialized) {
        PrivateKey privateKey = parsePrivateKey(serialized);
        if (!isRsa2048(privateKey)) {
            return null;
        }
        PublicKey publicKey = derivePublicKey(privateKey);
        if (!isRsa2048(publicKey)) {
            return null;
        }
        return new NormalizedKey(toPem("PRIVATE KEY", privateKey.getEncoded()), fingerprint(publicKey));
    }

    @Nullable
    public static String derivePublicKeyPem(@NonNull String privateKeyPem) {
        PrivateKey privateKey = parsePrivateKey(privateKeyPem.getBytes(StandardCharsets.UTF_8));
        if (!isRsa2048(privateKey)) {
            return null;
        }
        PublicKey publicKey = derivePublicKey(privateKey);
        if (!isRsa2048(publicKey)) {
            return null;
        }
        return toPem("PUBLIC KEY", publicKey.getEncoded());
    }

    @Nullable
    private static byte[] rsaEncrypt(@NonNull byte[] plaintext, @NonNull PublicKey key) {
        try {
            Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
            cipher.init(Cipher.ENCRYPT_MODE, key, OAEP_SHA256_SPEC);
            return cipher.doFinal(plaintext);
        } catch (Throwable ignore) {
            return null;
        }
    }

    @Nullable
    private static byte[] rsaDecrypt(@NonNull byte[] ciphertext, @NonNull PrivateKey key) {
        try {
            Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
            cipher.init(Cipher.DECRYPT_MODE, key, OAEP_SHA256_SPEC);
            return cipher.doFinal(ciphertext);
        } catch (Throwable ignore) {
            return null;
        }
    }

    @Nullable
    private static byte[] randomBytes(int size) {
        try {
            byte[] result = new byte[size];
            new SecureRandom().nextBytes(result);
            return result;
        } catch (Throwable ignore) {
            return null;
        }
    }

    @Nullable
    private static byte[][] aesEncrypt(@NonNull byte[] key, @NonNull byte[] plaintext) {
        try {
            byte[] iv = randomBytes(GCM_IV_BYTES);
            if (iv == null) {
                return null;
            }
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(GCM_TAG_BYTES * 8, iv));
            byte[] encryptedAndTag = cipher.doFinal(plaintext);
            if (encryptedAndTag.length <= GCM_TAG_BYTES) {
                return null;
            }
            int ciphertextSize = encryptedAndTag.length - GCM_TAG_BYTES;
            byte[] ciphertext = Arrays.copyOfRange(encryptedAndTag, 0, ciphertextSize);
            byte[] tag = Arrays.copyOfRange(encryptedAndTag, ciphertextSize, encryptedAndTag.length);
            return new byte[][]{iv, ciphertext, tag};
        } catch (Throwable ignore) {
            return null;
        }
    }

    @Nullable
    private static byte[] aesDecrypt(@NonNull byte[] key, @NonNull byte[] iv, @NonNull byte[] ciphertext, @NonNull byte[] tag) {
        try {
            ByteBuffer combined = ByteBuffer.allocate(ciphertext.length + tag.length);
            combined.put(ciphertext);
            combined.put(tag);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(GCM_TAG_BYTES * 8, iv));
            return cipher.doFinal(combined.array());
        } catch (Throwable ignore) {
            return null;
        }
    }

    @Nullable
    public static SecureTypes.MessagePayload encryptMessage(
            @NonNull String plaintext,
            @NonNull String recipientPublicKeyPem,
            @NonNull String selfPublicKeyPem,
            @NonNull String recipientKid) {
        PublicKey recipientPublicKey = parsePublicKey(recipientPublicKeyPem.getBytes(StandardCharsets.UTF_8));
        PublicKey selfPublicKey = parsePublicKey(selfPublicKeyPem.getBytes(StandardCharsets.UTF_8));
        if (!isRsa2048(recipientPublicKey) || !isRsa2048(selfPublicKey)) {
            return null;
        }
        byte[] aesKey = randomBytes(AES_KEY_BYTES);
        if (aesKey == null) {
            return null;
        }
        byte[][] encrypted = aesEncrypt(aesKey, plaintext.getBytes(StandardCharsets.UTF_8));
        if (encrypted == null) {
            return null;
        }
        byte[] encryptedForRecipient = rsaEncrypt(aesKey, recipientPublicKey);
        byte[] encryptedForSelf = rsaEncrypt(aesKey, selfPublicKey);
        if (encryptedForRecipient == null || encryptedForSelf == null) {
            return null;
        }
        return new SecureTypes.MessagePayload(
                recipientKid,
                SecureTypes.CIPHER_SUITE,
                encryptedForRecipient,
                encryptedForSelf,
                encrypted[0],
                encrypted[1],
                encrypted[2]
        );
    }

    @Nullable
    public static String decryptMessage(
            @NonNull SecureTypes.MessagePayload payload,
            @NonNull String privateKeyPem) {
        PrivateKey privateKey = parsePrivateKey(privateKeyPem.getBytes(StandardCharsets.UTF_8));
        if (!isRsa2048(privateKey)) {
            return null;
        }
        byte[] aesKey = rsaDecrypt(payload.encryptedKeyForRecipient, privateKey);
        if (aesKey == null) {
            aesKey = rsaDecrypt(payload.encryptedKeyForSelf, privateKey);
        }
        if (aesKey == null || aesKey.length != AES_KEY_BYTES) {
            return null;
        }
        byte[] plaintext = aesDecrypt(aesKey, payload.iv, payload.ciphertext, payload.tag);
        if (plaintext == null) {
            return null;
        }
        return new String(plaintext, StandardCharsets.UTF_8);
    }

    private static final class DerReader {
        private final byte[] data;
        private int offset;

        DerReader(@NonNull byte[] data) {
            this.data = data;
        }

        int position() {
            return offset;
        }

        void readTag(int expectedTag) throws Exception {
            int value = readByte();
            if (value != expectedTag) {
                throw new IllegalArgumentException("Unexpected ASN.1 tag");
            }
        }

        int readLength() throws Exception {
            int first = readByte();
            if ((first & 0x80) == 0) {
                return first;
            }
            int count = first & 0x7F;
            if (count <= 0 || count > 4) {
                throw new IllegalArgumentException("Invalid ASN.1 length");
            }
            int length = 0;
            for (int i = 0; i < count; i++) {
                length = (length << 8) | readByte();
            }
            return length;
        }

        @NonNull
        BigInteger readInteger() throws Exception {
            readTag(0x02);
            int length = readLength();
            if (length <= 0 || offset + length > data.length) {
                throw new IllegalArgumentException("Invalid ASN.1 INTEGER");
            }
            byte[] value = Arrays.copyOfRange(data, offset, offset + length);
            offset += length;
            return new BigInteger(1, value);
        }

        private int readByte() throws Exception {
            if (offset >= data.length) {
                throw new IllegalArgumentException("Unexpected end of ASN.1 stream");
            }
            return data[offset++] & 0xFF;
        }
    }
}

