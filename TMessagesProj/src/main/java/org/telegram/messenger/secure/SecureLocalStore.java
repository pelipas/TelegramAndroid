package org.telegram.messenger.secure;

import android.content.SharedPreferences;
import android.os.Build;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.text.TextUtils;
import android.util.Base64;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import java.nio.charset.StandardCharsets;
import java.security.KeyStore;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

public class SecureLocalStore {

    private static final String CONTACT_PREFIX = "secure.contact.";
    private static final String CONTACT_PUBLIC_SUFFIX = ".public_key";
    private static final String CONTACT_FINGERPRINT_SUFFIX = ".public_kid";

    private static final String SELF_PRIVATE_ENCRYPTED = "secure.self.private_key.encrypted";
    private static final String SELF_PRIVATE_IV = "secure.self.private_key.iv";
    private static final String SELF_PRIVATE_PLAIN = "secure.self.private_key.plain";
    private static final String SELF_FINGERPRINT = "secure.self.public_kid";

    private static final int MAX_PRIVATE_KEY_BYTES = 256 * 1024;

    private final int currentAccount;
    @NonNull
    private final SharedPreferences preferences;
    @NonNull
    private final String keyAlias;

    public SecureLocalStore(int currentAccount, @NonNull SharedPreferences preferences) {
        this.currentAccount = currentAccount;
        this.preferences = preferences;
        this.keyAlias = "SecureCommKey_" + currentAccount;
    }

    @NonNull
    private static String keyForContact(long dialogId, @NonNull String suffix) {
        return CONTACT_PREFIX + dialogId + suffix;
    }

    public void putContactPublicKey(long dialogId, @NonNull String publicKeyPem, @NonNull String fingerprint) {
        SharedPreferences.Editor editor = preferences.edit();
        editor.putString(keyForContact(dialogId, CONTACT_PUBLIC_SUFFIX), publicKeyPem);
        editor.putString(keyForContact(dialogId, CONTACT_FINGERPRINT_SUFFIX), fingerprint);
        editor.apply();
    }

    public void removeContactPublicKey(long dialogId) {
        SharedPreferences.Editor editor = preferences.edit();
        editor.remove(keyForContact(dialogId, CONTACT_PUBLIC_SUFFIX));
        editor.remove(keyForContact(dialogId, CONTACT_FINGERPRINT_SUFFIX));
        editor.apply();
    }

    @Nullable
    public SecureTypes.ContactKeyData getContactPublicKey(long dialogId) {
        String pem = preferences.getString(keyForContact(dialogId, CONTACT_PUBLIC_SUFFIX), null);
        if (TextUtils.isEmpty(pem)) {
            return null;
        }
        String fingerprint = preferences.getString(keyForContact(dialogId, CONTACT_FINGERPRINT_SUFFIX), "");
        return new SecureTypes.ContactKeyData(pem, fingerprint == null ? "" : fingerprint);
    }

    public boolean hasContactPublicKey(long dialogId) {
        return !TextUtils.isEmpty(preferences.getString(keyForContact(dialogId, CONTACT_PUBLIC_SUFFIX), null));
    }

    @Nullable
    public String getContactFingerprint(long dialogId) {
        String value = preferences.getString(keyForContact(dialogId, CONTACT_FINGERPRINT_SUFFIX), null);
        return TextUtils.isEmpty(value) ? null : value;
    }

    public void putSelfPrivateKey(@NonNull String privateKeyPem, @NonNull String fingerprint) {
        byte[] plaintext = privateKeyPem.getBytes(StandardCharsets.UTF_8);
        if (plaintext.length > MAX_PRIVATE_KEY_BYTES) {
            return;
        }
        SharedPreferences.Editor editor = preferences.edit();
        byte[][] encrypted = encryptPrivateKey(plaintext);
        if (encrypted != null) {
            editor.putString(SELF_PRIVATE_ENCRYPTED, toBase64(encrypted[0]));
            editor.putString(SELF_PRIVATE_IV, toBase64(encrypted[1]));
            editor.remove(SELF_PRIVATE_PLAIN);
        } else {
            editor.putString(SELF_PRIVATE_PLAIN, privateKeyPem);
            editor.remove(SELF_PRIVATE_ENCRYPTED);
            editor.remove(SELF_PRIVATE_IV);
        }
        editor.putString(SELF_FINGERPRINT, fingerprint);
        editor.apply();
    }

    public void removeSelfPrivateKey() {
        SharedPreferences.Editor editor = preferences.edit();
        editor.remove(SELF_PRIVATE_ENCRYPTED);
        editor.remove(SELF_PRIVATE_IV);
        editor.remove(SELF_PRIVATE_PLAIN);
        editor.remove(SELF_FINGERPRINT);
        editor.apply();
    }

    @Nullable
    public SecureTypes.SelfKeyData getSelfPrivateKey() {
        String privateKeyPem = readPrivateKeyPem();
        if (TextUtils.isEmpty(privateKeyPem)) {
            return null;
        }
        String fingerprint = preferences.getString(SELF_FINGERPRINT, "");
        return new SecureTypes.SelfKeyData(privateKeyPem, fingerprint == null ? "" : fingerprint);
    }

    @Nullable
    public String getSelfFingerprint() {
        String value = preferences.getString(SELF_FINGERPRINT, null);
        return TextUtils.isEmpty(value) ? null : value;
    }

    public boolean hasSelfPrivateKey() {
        return !TextUtils.isEmpty(readPrivateKeyPem());
    }

    @Nullable
    private String readPrivateKeyPem() {
        String encrypted = preferences.getString(SELF_PRIVATE_ENCRYPTED, null);
        String iv = preferences.getString(SELF_PRIVATE_IV, null);
        if (!TextUtils.isEmpty(encrypted) && !TextUtils.isEmpty(iv)) {
            byte[] decrypted = decryptPrivateKey(fromBase64(encrypted), fromBase64(iv));
            if (decrypted != null && decrypted.length > 0 && decrypted.length <= MAX_PRIVATE_KEY_BYTES) {
                return new String(decrypted, StandardCharsets.UTF_8);
            }
        }
        return preferences.getString(SELF_PRIVATE_PLAIN, null);
    }

    @Nullable
    private SecretKey getOrCreateSecretKey() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.M) {
            return null;
        }
        try {
            KeyStore keyStore = KeyStore.getInstance("AndroidKeyStore");
            keyStore.load(null);
            if (!keyStore.containsAlias(keyAlias)) {
                KeyGenerator keyGenerator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
                keyGenerator.init(new KeyGenParameterSpec.Builder(
                        keyAlias,
                        KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT
                )
                        .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                        .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                        .setKeySize(256)
                        .setRandomizedEncryptionRequired(true)
                        .build());
                keyGenerator.generateKey();
            }
            return (SecretKey) keyStore.getKey(keyAlias, null);
        } catch (Throwable ignore) {
            return null;
        }
    }

    @Nullable
    private byte[][] encryptPrivateKey(@NonNull byte[] privateKeyPem) {
        SecretKey key = getOrCreateSecretKey();
        if (key == null) {
            return null;
        }
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, key);
            byte[] ciphertext = cipher.doFinal(privateKeyPem);
            byte[] iv = cipher.getIV();
            if (ciphertext == null || iv == null || iv.length == 0) {
                return null;
            }
            return new byte[][]{ciphertext, iv};
        } catch (Throwable ignore) {
            return null;
        }
    }

    @Nullable
    private byte[] decryptPrivateKey(@Nullable byte[] ciphertext, @Nullable byte[] iv) {
        if (ciphertext == null || ciphertext.length == 0 || iv == null || iv.length == 0) {
            return null;
        }
        SecretKey key = getOrCreateSecretKey();
        if (key == null) {
            return null;
        }
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, iv));
            return cipher.doFinal(ciphertext);
        } catch (Throwable ignore) {
            return null;
        }
    }

    @NonNull
    private static String toBase64(@NonNull byte[] value) {
        return Base64.encodeToString(value, Base64.NO_WRAP);
    }

    @Nullable
    private static byte[] fromBase64(@Nullable String value) {
        if (TextUtils.isEmpty(value)) {
            return null;
        }
        try {
            return Base64.decode(value, Base64.NO_WRAP);
        } catch (Throwable ignore) {
            return null;
        }
    }
}

