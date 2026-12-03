# Change: Rotate signing keys and sign locally with P-384

**Status:** Merged · **Date:** 2026-12-03 · **Merged:** 2026-12-03 · **Owner:** Ant Stanley · **Target:** service (core, adapters, server), docs

The local key manager will sign with P-384 (`ES384`) as well as Ed25519, and the service will
publish verify-only public keys beside its signing key so an operator can change keys without
invalidating tokens already issued. `/keys`, the discovery document, `/revoke`, and
operator-token authentication will all honour the same published set. Deployments that still
sign with a 256-bit curve will log a startup warning. Existing configuration keeps working
unchanged.

---

## Motivation

The NSA's December 2026 advisory recommends RSA-3072 or P-384 as the classical baseline on the
way to post-quantum signatures, and it has been read as a warning about 256-bit elliptic
curves. Nothing public confirms an attack, but the service publishes its public key at `/keys`,
so a break would let anyone forge its access tokens. Local-key deployments have nowhere to
move: the adapter accepts only Ed25519.

Moving is also disruptive. `/keys` carries exactly one key, so changing it fails every
outstanding access token at once, and instances in a rolling deployment publish different sets.
The next migration, to ML-DSA, is another key change, so the overlap is needed twice.

---

## Affected spec pages

| Canonical page | Nature of change |
|---|---|
| [`.specs/service/specs/00-overview.md`](../../service/specs/00-overview.md) | Modify: key rotation enters the scope summary |
| [`.specs/service/specs/02-ports-and-adapters.md`](../../service/specs/02-ports-and-adapters.md) | Modify: `KeyManager` port and inventory; add the `KeyRing` adapter |
| [`.specs/service/specs/03-service-flows.md`](../../service/specs/03-service-flows.md) | Modify: access-token validation selects a published key |
| [`.specs/service/specs/04-http-api.md`](../../service/specs/04-http-api.md) | Modify: `/keys`, discovery algorithms, and the discovery Decision |
| [`.specs/service/specs/06-configuration.md`](../../service/specs/06-configuration.md) | Modify: `[key_manager]`, closed domains, cross-field rules |
| [`.specs/admin-ui/specs/00-overview.md`](../../admin-ui/specs/00-overview.md) | Modify: the single-key assumption |

---

## Proposed changes

### `00-overview.md` → Scope summary (Modify)

> | Signing-key rotation with verify-only keys | Yes | operator-driven: config change and restart; `[key_manager.verification_keys.*]` |
> | Config hot-reload, introspection | No | out of scope (see Non-goals) |

### `02-ports-and-adapters.md` → KeyManager (Modify)

> ```rust
> async fn sign(&self, payload: &[u8]) -> Result<Vec<u8>>;
> async fn verify(&self, payload: &[u8], signature: &[u8]) -> Result<bool>;
> async fn public_jwk(&self) -> Result<serde_json::Value>;
> fn algorithm(&self) -> &str;     // "EdDSA", "ES384", …
> fn key_id(&self) -> &str;        // JWT kid
>
> // Published key set. The provided implementations describe the signing key alone.
> async fn public_jwks(&self) -> Result<Vec<serde_json::Value>>;
> fn published_algorithms(&self) -> Vec<&str>;
> fn publishes(&self, kid: &str, algorithm: &str) -> bool;
> async fn verify_with(&self, kid: &str, algorithm: &str, payload: &[u8], signature: &[u8]) -> Result<bool>;
> ```
>
> The first five methods concern the one key that signs. The last four concern every key the
> service publishes: the signing key, then any verify-only keys. A key is selected by `kid` and
> `alg` together, so a token cannot choose an algorithm its key was not published with.
> `verify_with` returns `Ok(false)` for a pair that is not published.
>
> The local adapter parses a PKCS#8 PEM holding an Ed25519 or a P-384 key and reports `EdDSA` or
> `ES384`. A key of the other type than the configured `algorithm` fails at load.

### `02-ports-and-adapters.md` → Adapter inventory (Modify)

> | KeyManager | Local | `adapters/local_keys` | Ed25519 (`EdDSA`) or P-384 (`ES384`); PKCS#8 PEM from file or bytes |
> | KeyManager | Key ring | `adapters/key_ring` | wraps the signing adapter and adds verify-only keys from SPKI PEM files; used only when `[key_manager.verification_keys.*]` is set |

### `03-service-flows.md` → Validate access token, steps 2 and 3 (Modify)

> 2. Header: `typ == "at+jwt"` and `keys.publishes(kid, alg)`. The header is covered by the
>    signature but is not self-authenticating, so it may only select among keys this service
>    publishes, each pinned to one algorithm; the three members are required fields of the typed
>    header struct, so a header missing any of them fails to parse.
> 3. `keys.verify_with(kid, alg, signing_input, signature)` over `header.payload` exactly as
>    received. No claim is read before this step succeeds.

### `04-http-api.md` → Public routes, discovery, and Decisions (Modify)

> | GET | `/keys` | `keys` | JWKS: `{"keys":[…]}` from `KeyManager::public_jwks`, signing key first |

> `id_token_signing_alg_values_supported` populated from `KeyManager::published_algorithms()`,
> without duplicates and with the signing key's algorithm first.

> - *Discovery covers every published key.* **`id_token_signing_alg_values_supported` lists the
>   algorithm of each key at `/keys`.** A verifier that restricts itself to the advertised list
>   — the admin UI refuses a whole JWKS containing an unlisted algorithm — must still accept
>   tokens signed by a key that is being retired.

> Operator tokens are verified against the published set when the header's `kid` and `alg` name
> a published key, and otherwise against the signing key. The fallback keeps operator tokens
> minted without a `kid` working.

### `06-configuration.md` → `[key_manager]` (Modify)

> `adapter` (`local` | `kms`), with `[key_manager.local] { private_key_path, algorithm, kid }`
> or `[key_manager.kms] { key_id, algorithm, kid }`. `algorithm` is a JWS `alg` name (RFC 7518
> §3.1), validated at load against the algorithms the selected adapter can actually produce —
> `EdDSA` or `ES384` for `local`, and `RS`/`PS`/`ES` 256/384/512 for `kms`. AWS
> `SigningAlgorithmSpec` names such as `ECDSA_SHA_256` are not accepted. Skipped (noop) in the
> `admin` role.
>
> `[key_manager.verification_keys.<name>] { kid, algorithm, public_key_path }` publishes an
> additional public key that verifies and never signs. `<name>` is a label. `public_key_path`
> names an SPKI PEM file (`-----BEGIN PUBLIC KEY-----`) of at most 16 KiB; `algorithm` is any
> algorithm either adapter can produce. The file is read at startup, and a private key, a key
> that does not match `algorithm`, or an RSA modulus outside 2048 to 4096 bits is a startup
> error. The same form serves both adapters, and no retired private key needs to stay on the
> host.
>
> To rotate: publish the new public key as a verification key; once verifier caches have expired,
> make it the signing key and the old one a verification key; once the longest-lived token signed
> by the old key has expired, remove it. Until then a forged token under the old key still
> verifies, so a key believed compromised is removed at once, without the overlap.
>
> Startup logs a structured warning when the signing key, or any verification key, uses
> `EdDSA` or `ES256`.

### `06-configuration.md` → closed domains (Modify)

> | `key_manager.local.algorithm` | `SigningAlgorithm` | `EdDSA` \| `ES384` |
> | `key_manager.verification_keys.<name>.algorithm` | `SigningAlgorithm` | `EdDSA` or any `key_manager.kms.algorithm` value |

### `06-configuration.md` → cross-field validation (Modify)

> - **Distinct published keys.** At most 8 verification keys (`MAX_VERIFICATION_KEYS`), whose
>   `kid` values differ from each other and from the signing key's.

### `.specs/admin-ui/specs/00-overview.md` → Assumptions (Modify)

> - The service publishes its signing key and any verify-only keys, and lists each one's algorithm
>   in discovery. A session signed by a retired key lasts until that key leaves `/keys`.

---

## Type changes

None. `SigningAlgorithm` and the key-manager configuration are not in the canonical schema, and
the JWKS is an RFC 7517 document.

---

## Implementation notes

```
1. crates/core/src/ports/key_manager.rs: four provided methods.
2. crates/core/src/config.rs:2293-2388, 3385-3445: verification_keys, ES384 for local, kid rules.
3. crates/adapters/src/local_keys/mod.rs: an Ed25519 | P-384 signing key.
4. crates/adapters/src/key_ring/mod.rs: new; reuses parse_spki_to_jwk and verify_locally from kms.
5. crates/core/src/service/mod.rs:117-124, 298-315, 530: published set, and key selection.
6. crates/server: routes/keys.rs, routes/well_known.rs, middleware/operator_auth.rs, and
   bootstrap.rs:1508 (wrap in KeyRing; warn on 256-bit curves).
7. Docs and local-key examples move to P-384; add the rotation procedure.
```

---

## Merge plan

1. Apply each block above to its canonical page and bump that page's `**Date:**`.
2. Set `**Status:**` to `Merged`, add `**Merged:**`, and move this file to `changes/merged/`.
3. Update the row in `.specs/README.md`.

---

## Assumptions and open questions

### Assumptions

- Verifiers select keys by `kid` and refetch `/keys` when they meet an unknown one or their cache
  expires.

### Decisions

- *Stopgap algorithm.* **P-384.** It is on the NSA's recommended list, its signatures are 96
  bytes against RSA-3072's 384, and `p384` is already a dependency. KMS deployments can still
  choose RSA.
- *Ed25519 stays.* **`EdDSA` keeps working and warns.** The weakness is an inference, and
  refusing the only algorithm local deployments have today would break them on upgrade.
- *Verify-only keys are public-key files.* **SPKI PEM for both adapters.** A second key-manager
  instance would need the retired private key on disk, or KMS access to it at startup.
- *Named tables, not a list.* **`[key_manager.verification_keys.<name>]`.** Tables merge across
  config layers and are reachable from `OIDC_EXCHANGE__…` variables, like
  `[oauth21.resources.<name>]`; arrays are replaced whole.
- *Eight verification keys.* **A hard cap.** Rotation needs one or two. Eight plus the signing key
  stays within the admin UI's limit of nine advertised algorithms.
- *Rotation is operator-driven.* **No schedule and no hot reload.** The service cannot know when
  its verifiers' caches have expired.

### Open questions

- *ML-DSA.* Which parameter set, and when? It is a separate change, and it needs the admin UI to
  accept `AKP` keys before any such key is published.
