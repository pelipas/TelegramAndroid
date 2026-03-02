package org.telegram.messenger.secure;

import android.text.TextUtils;
import android.util.Base64;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import org.json.JSONException;
import org.json.JSONObject;

import java.nio.charset.StandardCharsets;

public final class SecureMessageCodec {

    private SecureMessageCodec() {
    }

    @NonNull
    private static String toBase64Url(@NonNull byte[] data) {
        return Base64.encodeToString(data, Base64.NO_WRAP | Base64.NO_PADDING | Base64.URL_SAFE);
    }

    @Nullable
    private static byte[] fromBase64Url(@NonNull String encoded) {
        try {
            return Base64.decode(encoded, Base64.NO_WRAP | Base64.URL_SAFE);
        } catch (Throwable ignore) {
            return null;
        }
    }

    public static boolean isEncodedMessage(@Nullable String text) {
        if (TextUtils.isEmpty(text)) {
            return false;
        }
        String trimmed = text.trim();
        return trimmed.startsWith(SecureTypes.ENCODED_OPEN_TAG) && trimmed.endsWith(SecureTypes.ENCODED_CLOSE_TAG);
    }

    @Nullable
    private static String extractBody(@Nullable String text) {
        if (!isEncodedMessage(text)) {
            return null;
        }
        String trimmed = text.trim();
        int bodyStart = SecureTypes.ENCODED_OPEN_TAG.length();
        int bodyEnd = trimmed.length() - SecureTypes.ENCODED_CLOSE_TAG.length();
        if (bodyEnd <= bodyStart) {
            return null;
        }
        return trimmed.substring(bodyStart, bodyEnd);
    }

    @NonNull
    public static String encodePayload(@NonNull SecureTypes.MessagePayload payload) throws JSONException {
        JSONObject object = new JSONObject();
        object.put("v", SecureTypes.PROTOCOL_VERSION);
        object.put("alg", payload.algorithm);
        object.put("to_kid", payload.toKid);
        object.put("ek_to", toBase64Url(payload.encryptedKeyForRecipient));
        object.put("ek_self", toBase64Url(payload.encryptedKeyForSelf));
        object.put("iv", toBase64Url(payload.iv));
        object.put("ct", toBase64Url(payload.ciphertext));
        object.put("tag", toBase64Url(payload.tag));

        String serialized = object.toString();
        String wrapped = toBase64Url(serialized.getBytes(StandardCharsets.UTF_8));
        return SecureTypes.ENCODED_OPEN_TAG + wrapped + SecureTypes.ENCODED_CLOSE_TAG;
    }

    @Nullable
    public static SecureTypes.MessagePayload decodePayload(@Nullable String text) {
        String body = extractBody(text);
        if (TextUtils.isEmpty(body)) {
            return null;
        }
        byte[] serialized = fromBase64Url(body);
        if (serialized == null || serialized.length == 0) {
            return null;
        }
        try {
            JSONObject object = new JSONObject(new String(serialized, StandardCharsets.UTF_8));
            String version = object.optString("v", "");
            String algorithm = object.optString("alg", "");
            String toKid = object.optString("to_kid", "");
            if (!SecureTypes.PROTOCOL_VERSION.equals(version) || TextUtils.isEmpty(algorithm) || TextUtils.isEmpty(toKid)) {
                return null;
            }
            byte[] ekTo = fromBase64Url(object.optString("ek_to", ""));
            byte[] ekSelf = fromBase64Url(object.optString("ek_self", ""));
            byte[] iv = fromBase64Url(object.optString("iv", ""));
            byte[] ct = fromBase64Url(object.optString("ct", ""));
            byte[] tag = fromBase64Url(object.optString("tag", ""));
            if (ekTo == null || ekSelf == null || iv == null || ct == null || tag == null) {
                return null;
            }
            if (ekTo.length == 0 || ekSelf.length == 0 || iv.length == 0 || ct.length == 0 || tag.length == 0) {
                return null;
            }
            return new SecureTypes.MessagePayload(toKid, algorithm, ekTo, ekSelf, iv, ct, tag);
        } catch (Throwable ignore) {
            return null;
        }
    }
}

