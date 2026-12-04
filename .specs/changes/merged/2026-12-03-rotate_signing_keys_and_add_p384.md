# Change: Rotate signing keys and sign locally with P-384

**Status:** Merged · **Date:** 2026-12-03 · **Merged:** 2026-12-03 · **Owner:** Ant Stanley · **Target:** service (core, adapters, server), docs

The local key manager now supports P-384 (`ES384`) alongside Ed25519, and the service can publish
verification-only public keys next to its active signing key so operators can rotate keys without
breaking tokens already in use. `/keys`, the OpenID Connect discovery document, `/revoke`, and
operator-token authentication all recognize the full published key set. Deployments that still
publish a 256-bit curve key log a warning at startup, while existing configurations continue to
work unchanged.

---

## Motivation

In December 2026, the NSA recommended RSA-3072 or P-384 as the minimum baseline for traditional
keys on the path to post-quantum cryptography. Some cryptographers interpret this as a warning
about 256-bit elliptic curves (Ed25519 and P-256). No attack has been published, but because
`oidc-exchange` exposes its public key at `/keys`, a break in the signing curve would allow
someone to forge access tokens. Previously, local-key deployments had no alternative because the
local adapter only accepted Ed25519.

Changing keys was also disruptive. `/keys` exposed only a single key, so replacing it invalidated
every active access token immediately and caused instances during a rolling deploy to serve
conflicting keys. Future migrations to post-quantum signing (such as ML-DSA) will also require a
key change, so smooth overlap during rotation is needed more than once.

---

## Affected spec pages

| Canonical page | Nature of change |
|---|---|
| [`.specs/service/specs/00-overview.md`](../../service/specs/00-overview.md) | Modify: add key rotation to the scope summary |
| [`.specs/service/specs/02-ports-and-adapters.md`](../../service/specs/02-ports-and-adapters.md) | Modify: extend the `KeyManager` port and adapter table; add the `KeyRing` adapter |
| [`.specs/service/specs/03-service-flows.md`](../../service/specs/03-service-flows.md) | Modify: look up keys from the published set during access-token validation |
| [`.specs/service/specs/04-http-api.md`](../../service/specs/04-http-api.md) | Modify: update `/keys`, discovery algorithms, operator-token verification, and the discovery decision |
| [`.specs/service/specs/06-configuration.md`](../../service/specs/06-configuration.md) | Modify: document `[key_manager]` changes, allowed algorithm values, and cross-field validation rules |
| [`.specs/admin-ui/specs/00-overview.md`](../../admin-ui/specs/00-overview.md) | Modify: update the single-key JWKS assumption |

---

## Proposed changes

### `00-overview.md` → Scope summary (Modify)

> | Signing-key rotation with verification-only keys | Yes | operator-managed via config update and restart (`[key_manager.verification_keys.*]`) |
> | Config hot-reload, introspection | No | out of scope (see Non-goals) |

### `02-ports-and-adapters.md` → KeyManager (Modify)

> ```rust
> async fn sign(&self, payload: &[u8]) -> Result<Vec<u8>>;
> async fn verify(&self, payload: &[u8], signature: &[u8]) -> Result<bool>;
> async fn public_jwk(&self) -> Result<serde_json::Value>;
> fn algorithm(&self) -> &str;     // "EdDSA", "ES384", …
> fn key_id(&self) -> &str;        // JWT kid
>
> // Published key set. The default implementations cover only the active signing key.
> async fn public_jwks(&self) -> Result<Vec<serde_json::Value>>;
> fn published_algorithms(&self) -> Vec<&str>;
> fn publishes(&self, kid: &str, algorithm: &str) -> bool;
> async fn verify_with(&self, kid: &str, algorithm: &str, payload: &[u8], signature: &[u8]) -> Result<bool>;
> ```
>
> The first five methods apply to the active signing key. The last four cover every key the service
> publishes: the active signing key first, followed by any verification-only keys. Keys are matched
> by both `kid` and `alg` together, so a token cannot pair a published key with a different
> algorithm. `verify_with` returns `Ok(false)` if the `(kid, algorithm)` pair is not published.
>
> The local adapter loads a PKCS#8 PEM file containing an Ed25519 or P-384 key and reports `EdDSA`
> or `ES384`; if the key type does not match the configured `algorithm`, loading fails.

### `02-ports-and-adapters.md` → Adapter inventory (Modify)

> | KeyManager | Local | `adapters/local_keys` | Ed25519 (`EdDSA`) or P-384 (`ES384`) private keys in PKCS#8 PEM format (from a file or raw bytes) |
> | KeyManager | Key ring | `adapters/key_ring` | wraps the active signing adapter and adds verification-only public keys from SPKI PEM files; enabled only when `[key_manager.verification_keys.*]` is configured |

### `03-service-flows.md` → Validate access token, steps 2 and 3 (Modify)

> 2. Header: `typ == "at+jwt"` and `keys.publishes(kid, alg)`. Even though the signature covers the
>    header, the header cannot be trusted on its own. It can only select a key that this service
>    publishes, and each key is locked to a single algorithm. All three fields (`typ`, `kid`, `alg`)
>    are required on the header struct, so any missing field fails parsing immediately.
> 3. `keys.verify_with(kid, alg, signing_input, signature)` over `header.payload` exactly as
>    received. No claims are read until this signature check succeeds.

### `04-http-api.md` → Public routes, discovery, and Decisions (Modify)

> | GET | `/keys` | `keys` | JWKS (`{"keys":[…]}`) from `KeyManager::public_jwks`, with the active signing key first |

> `id_token_signing_alg_values_supported` populated from `KeyManager::published_algorithms()`,
> deduplicated, with the active signing key's algorithm listed first.

> - *Discovery covers every published key.* **`id_token_signing_alg_values_supported` includes the
>   algorithm of every key published at `/keys`.** Some verifiers—including the admin UI—reject the
>   entire key set if any key uses an algorithm missing from discovery, so retiring keys must stay
>   advertised until they are removed from `/keys`.

> Operator tokens are verified against the matching published key when the token header's `kid` and
> `alg` match a published key. Otherwise, they fall back to verification with the active signing
> key so older operator tokens issued without a `kid` header keep working.

### `06-configuration.md` → `[key_manager]` (Modify)

> `adapter` (`local` | `kms`), paired with `[key_manager.local] { private_key_path, algorithm, kid }`
> or `[key_manager.kms] { key_id, algorithm, kid }`. `algorithm` must be a standard JWS `alg` name
> (RFC 7518 §3.1) supported by the chosen adapter: `EdDSA` or `ES384` for `local`, and
> `RS`/`PS`/`ES` 256/384/512 for `kms`. AWS `SigningAlgorithmSpec` names such as `ECDSA_SHA_256`
> are rejected. Ignored (replaced by the noop adapter) when `server.role = "admin"`.
>
> `[key_manager.verification_keys.<name>] { kid, algorithm, public_key_path }` publishes an extra
> public key that only verifies tokens and never signs new ones. `<name>` is a label of your
> choice. `public_key_path` points to a public-key PEM file (`-----BEGIN PUBLIC KEY-----`, SPKI
> format) of at most 16 KiB, and `algorithm` can be any algorithm supported by either adapter. The
> service reads this file at startup and fails fast if it contains a private key, does not match
> `algorithm`, or is an RSA key outside 2048–4096 bits. Both local and KMS deployments use the same
> public-key file format, so retired private keys never need to remain on the host.
>
> To rotate keys safely: publish the new public key under `verification_keys`; wait for verifier
> caches to expire; switch the new key to be the active signing key and move the old public key to
> `verification_keys`; wait for the longest token signed by the old key to expire; then remove the
> old key. Until the old key is removed, anyone holding it could still forge valid tokens, so a
> compromised key should be removed immediately without an overlap period.
>
> At startup, the service logs a structured warning for every published key (active or
> verification-only) that uses `EdDSA` or `ES256`.

### `06-configuration.md` → closed domains (Modify)

> | `key_manager.local.algorithm` | `SigningAlgorithm` | `EdDSA` \| `ES384` |
> | `key_manager.verification_keys.<name>.algorithm` | `SigningAlgorithm` | `EdDSA` or any `key_manager.kms.algorithm` value |

### `06-configuration.md` → cross-field validation (Modify)

> - **Unique published key IDs.** You can configure up to 8 verification keys
>   (`MAX_VERIFICATION_KEYS`), and every key's `kid` must be distinct from the other verification
>   keys and from the active signing key.

### `.specs/admin-ui/specs/00-overview.md` → Assumptions (Modify)

> - The service publishes its active signing key along with any verification-only keys, and lists
>   each key's algorithm in discovery. Admin sessions signed with a retired key remain valid until
>   that key is removed from `/keys`.

---

## Type changes

None. `SigningAlgorithm` and the key-manager configuration are not part of the canonical schema,
and the JWKS response follows RFC 7517.

---

## Implementation notes

```
1. crates/core/src/ports/key_manager.rs: four default methods for the published key set.
2. crates/core/src/config.rs:2293-2388, 3385-3445: verification_keys, ES384 for local, kid rules.
3. crates/adapters/src/local_keys/mod.rs: support both Ed25519 and P-384 signing keys.
4. crates/adapters/src/key_ring/mod.rs: new adapter reusing parse_spki_to_jwk and verify_locally from kms.
5. crates/core/src/service/mod.rs:117-124, 298-315, 530: published key set and key selection.
6. crates/server: routes/keys.rs, routes/well_known.rs, middleware/operator_auth.rs, and
   bootstrap.rs:1508 (wrap in KeyRing; log startup warnings for 256-bit curves).
7. Docs and local-key examples move to P-384; add the key rotation guide.
```

---

## Merge plan

1. Apply each change block above to its canonical spec page and bump that page's `**Date:**`.
2. Set `**Status:**` to `Merged`, add `**Merged:**`, and move this file into `changes/merged/`.
3. Update the matching row in `.specs/README.md`.

---

## Assumptions and open questions

### Assumptions

- Token verifiers look up public keys by `kid` and refresh `/keys` when they see an unrecognized
  `kid` or when their cache expires.

### Decisions

- *Interim algorithm:* **P-384.** It is on the NSA's recommended list, its signatures are much
  smaller than RSA-3072 (96 bytes vs. 384 bytes), and `p384` is already a crate dependency. AWS
  KMS deployments can still choose RSA if preferred.
- *Keep Ed25519 working:* **`EdDSA` still works, with a startup warning.** Because no attack has
  been published, rejecting Ed25519 outright would break existing local-key deployments on upgrade.
- *Verification-only keys use public-key files:* **SPKI PEM files for both local and KMS.** Loading
  a second full key manager would require keeping the retired private key on disk or keeping KMS
  access to it at startup.
- *Named tables instead of a list:* **`[key_manager.verification_keys.<name>]`.** Named tables
  merge cleanly across config layers and work with `OIDC_EXCHANGE__…` environment variables (just
  like `[oauth21.resources.<name>]`), whereas arrays are replaced whole.
- *Cap of eight verification keys:* **Hard limit of 8.** Normal rotation only needs one or two
  extra keys, and 8 plus the active signing key stays within the admin UI's cap of 9 advertised
  algorithms.
- *Operator-managed rotation:* **No automatic schedule or config hot-reload.** The service cannot
  tell when downstream verifiers have expired their `/keys` caches.

### Open questions

- *ML-DSA post-quantum signing:* Which parameter set should we choose, and when? That will be a
  separate change, and the admin UI will need to support `AKP` (Algorithm Key Pair) keys before
  the service can publish them.
