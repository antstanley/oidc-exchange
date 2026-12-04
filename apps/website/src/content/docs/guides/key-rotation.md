---
title: Rotate signing keys
description: Switch to a new access token signing key without breaking existing tokens or signing users out.
---

This guide walks you through switching `oidc-exchange` to a new access token signing key without breaking tokens that are already in use. Follow these steps to move from Ed25519 or P-256 to P-384, or to replace keys on a regular schedule.

Replacing a signing key safely happens in stages:

1. Apps and APIs that verify your tokens need to know about the **new** public key before you start signing with it.
2. They also need to keep trusting the **old** public key until every access token signed with it has expired.

You handle this overlap with `[key_manager.verification_keys.<name>]`. Any public key configured there is published at `/keys` so other services can verify tokens signed with it, while `oidc-exchange` never uses it to sign new tokens.

If you suspect a key has been leaked or compromised, skip the gradual rollout and go straight to [Replace a compromised key](#replace-a-compromised-key).

## Why move away from Ed25519 and P-256

In December 2026, the NSA [advised organizations to begin moving to post-quantum cryptography](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF) and recommended RSA-3072 or P-384 as the minimum standard for traditional (non-post-quantum) keys. Some cryptographers [interpret this guidance as a warning](https://words.filippo.io/nsa-advisory/) that 256-bit curves such as Ed25519 and P-256 may be weaker than previously assumed, although no attack has been published.

At startup, `oidc-exchange` logs a warning for every published key that uses `EdDSA` (Ed25519) or `ES256` (P-256). Moving to P-384 (`ES384`) is a practical interim step while post-quantum signing standards mature—P-384 itself is not post-quantum.

## Before you start

- **Check every app and API that verifies your tokens.** Make sure each one supports the new algorithm (such as `ES384`), selects keys using the token's key ID (`kid`), and refreshes `/keys` when it sees an unrecognized `kid` or when its cache expires.
- **Note your longest `/keys` cache duration.** Find out how long your apps and APIs cache the public keys from `/keys`. You will need to wait at least that long in Step 2.
- **Note your longest token lifetime.** Check `token.access_token_ttl`, any overrides under `[oauth21.resources.<name>]`, and any operator tokens (which can last up to 24 hours). You will need to wait at least that long in Step 4.

## Step 1: Create the new key and export both public keys

### Local keys

Generate a new P-384 private key and export its public key:

```bash
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -pkeyopt ec_param_enc:named_curve -out keys/new.pem
openssl pkey -in keys/new.pem -pubout -out keys/new.pub.pem
```

Keep `-pkeyopt ec_param_enc:named_curve`. On macOS, the built-in `openssl` otherwise writes the key in a format `oidc-exchange` cannot read.

Export the public key from your current signing key as well—you will need this file in Step 3:

```bash
openssl pkey -in keys/old.pem -pubout -out keys/old.pub.pem
```

If your current key is Ed25519 and you are on macOS, run this command with OpenSSL 3 or later, for example from `brew install openssl`. The built-in `openssl` cannot read Ed25519 keys: it fails with `unsupported algorithm` and leaves an empty `keys/old.pub.pem`.

### AWS KMS

Create a new P-384 signing key in AWS KMS and save its public key as a PEM file:

```bash
aws kms create-key --key-spec ECC_NIST_P384 --key-usage SIGN_VERIFY
aws kms get-public-key --key-id "$NEW_KEY_ARN" --output text --query PublicKey \
  | base64 --decode | openssl pkey -pubin -inform DER -out keys/new.pub.pem
```

Run the same `get-public-key` command with your old key's ARN and save the output to `keys/old.pub.pem`. You will need it in Step 3.

Before moving to Step 3, update your service's IAM role so it has `kms:Sign` and `kms:GetPublicKey` permissions on the **new** key's ARN. Keep both permissions on the **old** key's ARN until Step 3 is deployed everywhere.

> **Note:** `oidc-exchange` does not contact AWS KMS at startup—it only calls KMS the first time it signs a token or serves `/keys`. If a permission is missing, the ARN is wrong, or `algorithm` does not match the key, the service will still start normally and fail when token requests arrive.

## Step 2: Publish the new public key

Keep signing with your old key, and list the new public key under `verification_keys` so apps and APIs can start caching it.

With a local key:

```toml
[key_manager.local]
private_key_path = "./keys/old.pem"
algorithm = "EdDSA"
kid = "key-1"

[key_manager.verification_keys.next]
kid = "key-2"
algorithm = "ES384"
public_key_path = "./keys/new.pub.pem"
```

With AWS KMS, leave `[key_manager.kms]` as it is and add the same `verification_keys` block:

```toml
[key_manager.kms]
key_id = "arn:aws:kms:us-east-1:123456789012:key/old-key-id"
algorithm = "ES256"
kid = "key-1"

[key_manager.verification_keys.next]
kid = "key-2"
algorithm = "ES384"
public_key_path = "./keys/new.pub.pem"
```

Make sure `keys/new.pub.pem` is readable where the service runs. For a container or Lambda deployment, include the file in the image or deployment package.

Deploy this configuration to every running instance, then check `/keys` to confirm both keys appear:

```bash
curl -s https://auth.example.com/keys | jq -r '.keys[] | "\(.kid) \(.alg)"'
```

Wait until your longest `/keys` cache duration has passed so every app and API has picked up the new public key before you start signing with it.

## Step 3: Switch signing to the new key

Update your configuration so the new key becomes the active signing key and the old public key moves into `verification_keys`.

With a local key:

```toml
[key_manager.local]
private_key_path = "./keys/new.pem"
algorithm = "ES384"
kid = "key-2"

[key_manager.verification_keys.previous]
kid = "key-1"
algorithm = "EdDSA"
public_key_path = "./keys/old.pub.pem"
```

With AWS KMS:

```toml
[key_manager.kms]
key_id = "arn:aws:kms:us-east-1:123456789012:key/new-key-id"
algorithm = "ES384"
kid = "key-2"

[key_manager.verification_keys.previous]
kid = "key-1"
algorithm = "ES256"
public_key_path = "./keys/old.pub.pem"
```

Deploy this configuration to every running instance:

- New access tokens are now signed with the new key.
- Existing access tokens signed by the old key continue to verify until they expire.
- Refresh tokens are not signed, so user sessions stay active.
- Operator tokens signed by the old key continue to work during the overlap only if their header includes a `kid`.

Next, confirm that signing actually works with the new key. Starting cleanly is not enough to confirm a KMS setup, because KMS errors only appear on the first signing call. Sign in or refresh a session, then decode the header of the new access token:

```bash
printf '%s' "$ACCESS_TOKEN" \
  | jq -rR 'split(".")[0] | gsub("-"; "+") | gsub("_"; "/") | @base64d | fromjson | "\(.kid) \(.alg)"'
```

This should print the new `kid` and algorithm—for example, `key-2 ES384`. If sign-in fails instead, check the service logs for a KMS error and verify the key ARN, IAM permissions, and `algorithm`.

## Step 4: Retire the old key

Wait until your longest token lifetime has passed so that every access token signed with the old key has expired. Then:

1. Delete the `[key_manager.verification_keys.previous]` section from your configuration and deploy to every instance.
2. Delete the old private key file, or schedule the old KMS key for deletion.

Do not skip this step. As long as the old public key stays listed at `/keys`, anyone with the old private key can still create tokens that your services will accept.

## Replace a compromised key

If you suspect a signing key has been leaked or compromised, cut it off immediately instead of using an overlap window:

1. Do **not** list the compromised key under `verification_keys`.
2. Configure only the new signing key with a new `kid`, and deploy to every instance.
3. Restart your apps and APIs—or clear their `/keys` caches—so they stop accepting the old key immediately rather than waiting for their caches to expire.

As soon as apps and APIs reload `/keys`, access tokens signed by the compromised key stop working. Signed-in users recover automatically the next time their client uses a refresh token to get a new access token.
