package org.telegram.messenger.secure;

import androidx.annotation.NonNull;

public final class SecureTypes {

    private SecureTypes() {
    }

    public static final String PROTOCOL_VERSION = "SCM1";
    public static final String CIPHER_SUITE = "RSA-OAEP-SHA256+A256GCM";
    public static final String ENCODED_OPEN_TAG = "<ENCODED>";
    public static final String ENCODED_CLOSE_TAG = "</ENCODED>";

    public static final class ContactKeyData {
        @NonNull
        public final String publicKeyPem;
        @NonNull
        public final String fingerprint;

        public ContactKeyData(@NonNull String publicKeyPem, @NonNull String fingerprint) {
            this.publicKeyPem = publicKeyPem;
            this.fingerprint = fingerprint;
        }
    }

    public static final class SelfKeyData {
        @NonNull
        public final String privateKeyPem;
        @NonNull
        public final String fingerprint;

        public SelfKeyData(@NonNull String privateKeyPem, @NonNull String fingerprint) {
            this.privateKeyPem = privateKeyPem;
            this.fingerprint = fingerprint;
        }
    }

    public static final class MessagePayload {
        @NonNull
        public final String toKid;
        @NonNull
        public final String algorithm;
        @NonNull
        public final byte[] encryptedKeyForRecipient;
        @NonNull
        public final byte[] encryptedKeyForSelf;
        @NonNull
        public final byte[] iv;
        @NonNull
        public final byte[] ciphertext;
        @NonNull
        public final byte[] tag;

        public MessagePayload(
                @NonNull String toKid,
                @NonNull String algorithm,
                @NonNull byte[] encryptedKeyForRecipient,
                @NonNull byte[] encryptedKeyForSelf,
                @NonNull byte[] iv,
                @NonNull byte[] ciphertext,
                @NonNull byte[] tag) {
            this.toKid = toKid;
            this.algorithm = algorithm;
            this.encryptedKeyForRecipient = encryptedKeyForRecipient;
            this.encryptedKeyForSelf = encryptedKeyForSelf;
            this.iv = iv;
            this.ciphertext = ciphertext;
            this.tag = tag;
        }
    }

    public static final class OutgoingMessage {
        @NonNull
        public final String encodedText;
        @NonNull
        public final String toKid;
        @NonNull
        public final String algorithm;

        public OutgoingMessage(@NonNull String encodedText, @NonNull String toKid, @NonNull String algorithm) {
            this.encodedText = encodedText;
            this.toKid = toKid;
            this.algorithm = algorithm;
        }
    }
}

