---
title: Rotate signing keys
description: Change the access token signing key without invalidating tokens already issued.
---

This guide changes the key that signs access tokens. Use it to move from Ed25519 or P-256 to P-384, or to replace a key on a schedule.

A verifier needs to know the new key before it signs, and needs the old key until its last token expires. `[key_manager.verification_keys.<name>]` publishes extra public keys at `/keys` for that overlap. They verify tokens and never sign.

If you believe a key is compromised, skip to [Replace a compromised key](#replace-a-compromised-key).

## Why move off Ed25519 and P-256

In December 2026 the NSA [advised an immediate move to post-quantum cryptography](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF), with RSA-3072 or P-384 as the classical baseline. Some cryptographers [read it as a warning](https://words.filippo.io/nsa-advisory/) that 256-bit curves, including Ed25519 and P-256, are weaker than expected. No attack has been published.

The service logs a startup warning for each published key that uses `EdDSA` or `ES256`. P-384 is an interim choice. It is not post-quantum.

## Before you start

- Check that everything that verifies your tokens supports the new algorithm, selects keys by `kid`, and refetches `/keys`.
- Find the longest time a verifier caches `/keys`.
- Find your longest token lifetime. Check `token.access_token_ttl`, each `[oauth21.resources.<name>]` override, and any operator tokens, which can last up to 24 hours.

## Step 1: Create the new key

For a local key:

```bash
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -pkeyopt ec_param_enc:named_curve -out keys/new.pem
openssl pkey -in keys/new.pem -pubout -out keys/new.pub.pem
```

The `named_curve` option matters on macOS, where the built-in `openssl` otherwise writes a key the service cannot read.

For AWS KMS:

```bash
aws kms create-key --key-spec ECC_NIST_P384 --key-usage SIGN_VERIFY
aws kms get-public-key --key-id "$NEW_KEY_ARN" --output text --query PublicKey \
  | base64 --decode | openssl pkey -pubin -inform DER -out keys/new.pub.pem
```

Export the old public key too. You need it in step 3.

```bash
openssl pkey -in keys/old.pem -pubout -out keys/old.pub.pem
```

For a KMS key, use the `get-public-key` command with the old key's ARN.

For AWS KMS, also allow the service's role to use the new key. It needs `kms:Sign` and `kms:GetPublicKey` on the new key's ARN, and keeps both on the old key until step 3 is deployed everywhere. Do this before step 3. The service first calls KMS when it signs a token or serves `/keys`, not when it starts, so an instance with a missing permission, a wrong ARN, or an `algorithm` that does not match the key starts normally and then fails those requests.

## Step 2: Publish the new key

Keep signing with the old key, and add the new one:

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

With AWS KMS, the signing key section stays as it is and the verification key is the same:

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

The public key file must be readable where the service runs. For a container or a Lambda function, add it to the image or package.

Deploy to every instance, then wait for the longest verifier cache time. Check that both keys are listed:

```bash
curl -s https://auth.example.com/keys | jq -r '.keys[] | "\(.kid) \(.alg)"'
```

## Step 3: Sign with the new key

Swap the two keys:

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

Deploy to every instance. New tokens use the new key, and existing tokens still verify. Refresh tokens are not signed, so sessions continue. Operator tokens signed by the old key need a `kid` header to keep working.

Then check that the new key signs. A successful start does not prove it, because a KMS mistake appears only when the service first signs. Sign in again, or refresh a session, and decode the header of the new access token:

```bash
printf '%s' "$ACCESS_TOKEN" \
  | jq -rR 'split(".")[0] | gsub("-"; "+") | gsub("_"; "/") | @base64d | fromjson | "\(.kid) \(.alg)"'
```

It must print the new `kid` and algorithm, for example `key-2 ES384`. If signing in fails instead, check the service log for a KMS error and fix the key ARN, the permissions, or `algorithm`.

## Step 4: Remove the old key

Wait for your longest token lifetime, then delete the `verification_keys` entry and deploy. Delete the old private key, or schedule the KMS key for deletion.

Do not skip this step. While the old key is published, a token forged with it still verifies.

## Replace a compromised key

Do not publish the old key as a verification key. Configure only the new key, with a new `kid`, and deploy to every instance.

Tokens signed by the old key stop working as verifiers refetch `/keys`. Clients recover by refreshing. Verifiers that cache `/keys` keep accepting the old key until their cache expires, so restart them or clear their caches.
