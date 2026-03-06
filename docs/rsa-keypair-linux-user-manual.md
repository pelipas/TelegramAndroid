# RSA Key Pair Manual (Linux)

This guide shows how to create an RSA-2048 key pair for Secure Communication.

## 1. Prepare a local key folder

```bash
mkdir -p ~/.shifrogram/keys
chmod 700 ~/.shifrogram
chmod 700 ~/.shifrogram/keys
cd ~/.shifrogram/keys
```

## 2. Generate a private key (RSA-2048)

```bash
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out my_private_key.pem
chmod 600 my_private_key.pem
```

## 3. Generate the matching public key

```bash
openssl rsa -pubout -in my_private_key.pem -out my_public_key.pem
chmod 644 my_public_key.pem
```

## 4. Validate the keys

```bash
openssl pkey -in my_private_key.pem -check -noout
openssl rsa -pubin -in my_public_key.pem -text -noout | head -n 20
```

## 5. (Optional) Print key fingerprints for verification

```bash
openssl pkey -in my_private_key.pem -pubout -outform DER | sha256sum
openssl pkey -pubin -in my_public_key.pem -outform DER | sha256sum
```

Both commands should produce the same SHA-256 fingerprint.

## 6. Import keys into the app

- Import `my_private_key.pem` into your own profile as the secure private key.
- Share and import `my_public_key.pem` for contacts that should receive encrypted messages.

## 7. Security rules

- Never share `my_private_key.pem`.
- Back it up to an encrypted storage location.
- If a private key is exposed, generate a new key pair and replace keys in the app.
