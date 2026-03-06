# Secure Communication For TelegramAndroid

Date: 2026-03-02
Status: Proposed
Owner: Client-side (Android)

## 1. Goal

Implement Telegram Desktop "Secure communication" behavior in TelegramAndroid with the same protocol and UX intent:

1. Per-contact RSA-2048 public key import/replace/remove (local only).
2. My RSA-2048 private key import/replace/remove (local only).
3. Automatic secure send mode for contacts that have a bound public key.
4. Outgoing secure messages are regular text messages with payload inside `<ENCODED>...</ENCODED>`.
5. Incoming encoded messages are decrypted locally with my private key.
6. Decrypted plaintext is persisted locally and never sent to Telegram servers.

## 2. Protocol (Parity With Desktop)

Use the existing desktop protocol unchanged.

Transport text:

`<ENCODED>{BASE64URL(JSON)}</ENCODED>`

Payload version: `SCM1`

Cipher suite: `RSA-OAEP-SHA256+A256GCM`

JSON fields:

1. `v`
2. `alg`
3. `to_kid`
4. `ek_to`
5. `ek_self`
6. `iv`
7. `ct`
8. `tag`

Notes:

1. `ek_to` is AES key wrapped by contact public key.
2. `ek_self` is AES key wrapped by my public key (when available).
3. If my private key is not imported yet, use contact public key for `ek_self` fallback for protocol compatibility.

## 3. Android Architecture

Add a dedicated account-scoped controller and helper classes.

Proposed classes:

1. `org.telegram.messenger.SecureMessagesController`
2. `org.telegram.messenger.secure.SecureCrypto`
3. `org.telegram.messenger.secure.SecureMessageCodec`
4. `org.telegram.messenger.secure.SecureTypes`
5. `org.telegram.messenger.secure.SecureLocalStore`

Integration:

1. `MessagesController` holds `SecureMessagesController` and exposes `getSecureMessagesController()`.
2. `AccountInstance` exposes `getSecureMessagesController()` for UI and send pipeline access.

## 4. Storage Model

### 4.1 Contact Public Keys

Store per account and per user dialog id in `mainconfig{account}`:

1. Normalized public key PEM
2. Public key fingerprint (`kid`, sha256 of normalized SPKI DER, hex)
3. Update timestamp

Only user dialogs are supported. No groups/channels in v1.

### 4.2 My Private Key

Store per account:

1. Encrypted private key payload
2. Derived public key fingerprint (`kid`)
3. Update timestamp

At-rest protection:

1. Encrypt private key with AES-GCM key from Android Keystore (`AndroidKeyStore`).
2. Persist ciphertext and IV in `mainconfig{account}`.

### 4.3 Decrypted Plaintext

Persist in message local custom params (already local-only DB path):

1. Add `secureDecodedText` and secure metadata fields to `TLRPC.Message` custom section.
2. Extend `MessageCustomParamsHelper` to serialize/deserialize these fields in a new custom params version.

Why this approach:

1. Reuses existing local message persistence.
2. Avoids a new DB table migration.
3. Handles local id -> server id transitions naturally.

## 5. UI Design

### 5.1 Contact Profile Actions

In `ProfileActivity` overflow menu for user contacts:

1. `Import secure public key` when missing.
2. `Replace secure public key` when present.
3. `Remove secure public key` when present.
4. Optional `View secure key fingerprint` when present.

File import:

1. Use `ACTION_GET_CONTENT` and read key bytes from content URI.
2. Validate key format and key size before save.
3. Show success/error bulletin.

### 5.2 Private Key Management

Add in `PrivacySettingsActivity` security section:

1. New row: `Secure communication key`.
2. Row subtitle/status: `Not set` or fingerprint short form.
3. Tap opens actions sheet:
   - `Import my private key`
   - `Replace my private key`
   - `Remove my private key`

### 5.3 Chat UX

No separate dialog type. Chat remains visually normal.

Behavior:

1. Secure mode is auto-enabled when target contact has a public key.
2. Send flow transparently encrypts text.
3. Optional small lock indicator in composer hint as non-blocking affordance.

## 6. Send Flow

Primary integration point:

1. `ChatActivityEnterView.processSendingText(...)`

Flow:

1. Before creating `SendMessageParams`, check `SecureMessagesController.isSecureByDefault(dialogId)`.
2. If true, encrypt plaintext part into encoded wire text.
3. Clear entities for encoded wire text.
4. Set `SendMessageParams.message` to encoded text.
5. Persist original plaintext into secure custom fields for local rendering.

Chunking rule:

1. Existing split by `maxMessageLength` is not enough for secure payload overhead.
2. Implement dynamic chunking: encrypt candidate chunk, verify encoded wire size <= `maxMessageLength`, shrink if needed.

## 7. Receive Flow

Primary integration point:

1. `MessageObject.updateMessageText(...)`

Flow:

1. If text is not `<ENCODED>...</ENCODED>`, keep default behavior.
2. If secure-decoded text already exists in custom params, render it.
3. Else try decode with stored private key:
   - Parse SCM1 payload
   - Decrypt AES key (`ek_to` then fallback `ek_self`)
   - AES-GCM decrypt ciphertext
4. On success:
   - Save plaintext and secure metadata to message custom params
   - Render decrypted text
5. On failure:
   - Keep encoded text as raw fallback
   - Mark decode error metadata (optional)

## 8. Refresh and Notification

After key import/replace/remove:

1. Post `NotificationCenter.updateAllMessages` for currently open dialog(s) to force rebind.
2. Post `NotificationCenter.updateInterfaces` with `UPDATE_MASK_MESSAGE_TEXT` for dialogs list preview refresh.

## 9. File/Code Touch Plan

Core:

1. `TMessagesProj/src/main/java/org/telegram/messenger/MessagesController.java`
2. `TMessagesProj/src/main/java/org/telegram/messenger/AccountInstance.java`
3. `TMessagesProj/src/main/java/org/telegram/messenger/MessageObject.java`
4. `TMessagesProj/src/main/java/org/telegram/messenger/MessageCustomParamsHelper.java`
5. `TMessagesProj/src/main/java/org/telegram/tgnet/TLRPC.java`
6. `TMessagesProj/src/main/java/org/telegram/ui/Components/ChatActivityEnterView.java`

UI:

1. `TMessagesProj/src/main/java/org/telegram/ui/ProfileActivity.java`
2. `TMessagesProj/src/main/java/org/telegram/ui/PrivacySettingsActivity.java`
3. `TMessagesProj/src/main/res/values/strings.xml`

New files:

1. `TMessagesProj/src/main/java/org/telegram/messenger/SecureMessagesController.java`
2. `TMessagesProj/src/main/java/org/telegram/messenger/secure/SecureCrypto.java`
3. `TMessagesProj/src/main/java/org/telegram/messenger/secure/SecureMessageCodec.java`
4. `TMessagesProj/src/main/java/org/telegram/messenger/secure/SecureTypes.java`
5. `TMessagesProj/src/main/java/org/telegram/messenger/secure/SecureLocalStore.java`

## 10. Implementation Phases

### Phase 1: Core Crypto + Local Store

1. Add key normalization and fingerprint logic for RSA-2048.
2. Add SCM1 encoder/decoder.
3. Add local key persistence (public keys + encrypted private key).
4. Add message secure custom fields and custom params serialization version bump.

Exit criteria:

1. Core helper-level roundtrip works (encrypt/decrypt/codec).
2. Key import validation catches invalid key and non-2048 key.

### Phase 2: Send/Receive Integration

1. Wire secure send in `ChatActivityEnterView`.
2. Implement dynamic secure chunking.
3. Wire decode in `MessageObject.updateMessageText`.
4. Persist decrypted plaintext via custom params.

Exit criteria:

1. Encoded message is sent to server for secure contacts.
2. Decrypted text appears locally for incoming encoded messages.

### Phase 3: UI Management

1. Add contact profile key management actions.
2. Add private key management row in privacy/security.
3. Add success/error bulletins and fingerprints.

Exit criteria:

1. User can import/replace/remove keys from UI without restart.
2. Secure mode auto-applies for keyed contacts.

### Phase 4: Stabilization

1. Handle retries/editing edge cases for secure messages.
2. Refresh dialogs/chat views after key changes.
3. Add diagnostics logs under debug builds.

Exit criteria:

1. No regressions in normal text sending.
2. No crashes with malformed encoded payloads.

## 11. Test Plan

Automated (new JVM tests under a new test source set or local harness):

1. RSA-2048 key normalization for PEM/DER.
2. Reject invalid key and wrong key size.
3. SCM1 encode/decode equivalence.
4. Encrypt/decrypt roundtrip.
5. Tamper detection (`ct`, `tag`, `iv`, wrapped keys).
6. Dynamic chunking respects message size limit.

Manual QA:

1. Import contact key, send secure text, verify receiver decrypts.
2. Import private key after receiving encoded messages, verify historical messages decode after refresh.
3. Replace keys and confirm new messages use new fingerprint.
4. Remove keys and confirm fallback to normal plaintext send.

## 12. Risks and Mitigations

1. RSA payload size and wire expansion can overflow max length.
   - Mitigation: dynamic chunking based on actual encoded size.
2. Private key parsing variability (PKCS#1 vs PKCS#8).
   - Mitigation: support both normalization paths.
3. Message refresh after late private key import.
   - Mitigation: explicit message refresh notifications and force rebind.
4. Existing translation custom params compatibility.
   - Mitigation: versioned `MessageCustomParamsHelper` backward-compatible reader.

## 13. Non-Goals For First Android Release

1. Group/channel secure mode.
2. Server-side key distribution or trust chain.
3. Cross-device secure key sync.
4. Search indexing over decrypted plaintext.

