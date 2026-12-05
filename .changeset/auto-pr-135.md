---
"@oidc-exchange/node": patch
---

Skip JWKS keys the admin UI cannot use instead of refusing the set

**What changes**

F12 (review handover). The service accepts any non-blank `kid` and any RSA modulus from 2,048 to 4,096 bits. The admin UI refused the **whole** JWKS for a `kid` outside `[A-Za-z0-9._~-]` or for a modulus whose top bit is clear. One verification-only key such as `kid = "key 2024/01"` therefore stopped every admin sign-in.

- **Skip, don't refuse.** `parseJwks` now leaves out any key it cannot use and logs one `console.warn` with each key's position and reason (no key material). The set is refused only when no key is usable or two keys share a `kid`. The duplicate check covers skipped keys too, because the UI could not tell which key signed a token.
- **The token's own key must still be valid.** A token signed with a skipped key finds no key and is refused. That goes through the existing unknown-`kid` refresh path with its cooldown and negative cache, and the skipped kids are not listed as known.
- **RSA size.** The check computes the modulus bit length (≥ 2048, no leading zero byte) instead of requiring a multiple of 8, matching the service.
- **No startup rejection on the service.** As the handover asks, existing deployments keep starting.

**Tests (vitest; on `main` before the fix)**

…
