package org.telegram.messenger;

import android.content.SharedPreferences;
import android.text.TextUtils;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import org.telegram.messenger.secure.SecureCrypto;
import org.telegram.messenger.secure.SecureLocalStore;
import org.telegram.messenger.secure.SecureMessageCodec;
import org.telegram.messenger.secure.SecureTypes;

public class SecureMessagesController extends BaseController {

    public static final class IncomingDecryptionResult {
        @NonNull
        public final String plaintext;
        @NonNull
        public final String toKid;
        @NonNull
        public final String algorithm;

        public IncomingDecryptionResult(@NonNull String plaintext, @NonNull String toKid, @NonNull String algorithm) {
            this.plaintext = plaintext;
            this.toKid = toKid;
            this.algorithm = algorithm;
        }
    }

    @NonNull
    private final SecureLocalStore localStore;

    public SecureMessagesController(int currentAccount, @NonNull SharedPreferences preferences) {
        super(currentAccount);
        localStore = new SecureLocalStore(currentAccount, preferences);
    }

    public boolean isSupportedDialog(long dialogId) {
        return DialogObject.isUserDialog(dialogId) && dialogId != getUserConfig().getClientUserId();
    }

    public boolean hasContactPublicKey(long dialogId) {
        return isSupportedDialog(dialogId) && localStore.hasContactPublicKey(dialogId);
    }

    @Nullable
    public String getContactFingerprint(long dialogId) {
        if (!isSupportedDialog(dialogId)) {
            return null;
        }
        return localStore.getContactFingerprint(dialogId);
    }

    public boolean isSecureByDefault(long dialogId) {
        return hasContactPublicKey(dialogId);
    }

    @Nullable
    public SecureCrypto.NormalizedKey normalizeContactPublicKey(@NonNull byte[] keyBytes) {
        return SecureCrypto.normalizePublicKeyRsa2048(keyBytes);
    }

    public boolean importContactPublicKey(long dialogId, @NonNull byte[] keyBytes) {
        if (!isSupportedDialog(dialogId)) {
            return false;
        }
        SecureCrypto.NormalizedKey normalizedKey = SecureCrypto.normalizePublicKeyRsa2048(keyBytes);
        if (normalizedKey == null) {
            return false;
        }
        localStore.putContactPublicKey(dialogId, normalizedKey.pem, normalizedKey.fingerprint);
        notifyKeyUpdate(dialogId);
        return true;
    }

    public void removeContactPublicKey(long dialogId) {
        if (!isSupportedDialog(dialogId)) {
            return;
        }
        localStore.removeContactPublicKey(dialogId);
        notifyKeyUpdate(dialogId);
    }

    @Nullable
    public SecureCrypto.NormalizedKey normalizeSelfPrivateKey(@NonNull byte[] keyBytes) {
        return SecureCrypto.normalizePrivateKeyRsa2048(keyBytes);
    }

    public boolean importSelfPrivateKey(@NonNull byte[] keyBytes) {
        SecureCrypto.NormalizedKey normalizedKey = SecureCrypto.normalizePrivateKeyRsa2048(keyBytes);
        if (normalizedKey == null) {
            return false;
        }
        localStore.putSelfPrivateKey(normalizedKey.pem, normalizedKey.fingerprint);
        notifyKeyUpdate(0);
        return true;
    }

    public void removeSelfPrivateKey() {
        localStore.removeSelfPrivateKey();
        notifyKeyUpdate(0);
    }

    public boolean hasSelfPrivateKey() {
        return localStore.hasSelfPrivateKey();
    }

    @Nullable
    public String getSelfFingerprint() {
        return localStore.getSelfFingerprint();
    }

    @Nullable
    public SecureTypes.OutgoingMessage encryptOutgoingMessage(long dialogId, @NonNull String plaintext) {
        if (!isSupportedDialog(dialogId) || TextUtils.isEmpty(plaintext)) {
            return null;
        }
        SecureTypes.ContactKeyData contactKeyData = localStore.getContactPublicKey(dialogId);
        if (contactKeyData == null || TextUtils.isEmpty(contactKeyData.publicKeyPem) || TextUtils.isEmpty(contactKeyData.fingerprint)) {
            return null;
        }

        String selfPublicPem = contactKeyData.publicKeyPem;
        SecureTypes.SelfKeyData selfKeyData = localStore.getSelfPrivateKey();
        if (selfKeyData != null && !TextUtils.isEmpty(selfKeyData.privateKeyPem)) {
            String derivedSelfPublicPem = SecureCrypto.derivePublicKeyPem(selfKeyData.privateKeyPem);
            if (!TextUtils.isEmpty(derivedSelfPublicPem)) {
                selfPublicPem = derivedSelfPublicPem;
            }
        }

        SecureTypes.MessagePayload payload = SecureCrypto.encryptMessage(
                plaintext,
                contactKeyData.publicKeyPem,
                selfPublicPem,
                contactKeyData.fingerprint
        );
        if (payload == null) {
            return null;
        }
        try {
            return new SecureTypes.OutgoingMessage(
                    SecureMessageCodec.encodePayload(payload),
                    payload.toKid,
                    payload.algorithm
            );
        } catch (Throwable e) {
            if (BuildVars.LOGS_ENABLED) {
                FileLog.e(e);
            }
            return null;
        }
    }

    @Nullable
    public IncomingDecryptionResult decryptIncomingMessage(@Nullable String text) {
        if (!SecureMessageCodec.isEncodedMessage(text)) {
            return null;
        }
        SecureTypes.SelfKeyData selfKeyData = localStore.getSelfPrivateKey();
        if (selfKeyData == null || TextUtils.isEmpty(selfKeyData.privateKeyPem)) {
            return null;
        }
        SecureTypes.MessagePayload payload = SecureMessageCodec.decodePayload(text);
        if (payload == null) {
            return null;
        }
        String plaintext = SecureCrypto.decryptMessage(payload, selfKeyData.privateKeyPem);
        if (TextUtils.isEmpty(plaintext)) {
            return null;
        }
        return new IncomingDecryptionResult(plaintext, payload.toKid, payload.algorithm);
    }

    private void notifyKeyUpdate(long dialogId) {
        if (dialogId != 0) {
            getNotificationCenter().postNotificationName(NotificationCenter.updateAllMessages, dialogId);
        }
        getNotificationCenter().postNotificationName(NotificationCenter.updateInterfaces, MessagesController.UPDATE_MASK_MESSAGE_TEXT);
    }
}
