---
"@oidc-exchange/node": patch
---

Resolve the client address only from the entries your proxies wrote

Behind a proxy listed in `server.trusted_proxies`, a client could choose the address the service resolved for it. The service kept only the first 1,024 characters of `X-Forwarded-For` and read only its first line, then picked an entry from the right. A long header pushed the address the proxy appended out of view, and a proxy that added its own line was not read at all. A client could then pose as a different address on every request, which escaped `per_ip` and `per_ip_failures`, or spend another address's failed sign-in budget and lock it out, and the forged address was stored with sessions and audit events. A header with more than 16 entries also fell back to the proxy's own address.

The service now reads every `X-Forwarded-For` line in order and counts `trusted_proxy_hops` entries from the right-hand end. It reads nothing to the left of that entry, so how long the client's part is, how many entries or lines it holds, or whether it is valid text no longer matters. An IPv4-mapped peer such as `::ffff:10.0.0.5` now matches IPv4 ranges in `trusted_proxies`, and is recorded in its IPv4 form. A range you wrote in the mapped form, such as `::ffff:10.0.0.0/104`, still matches.

Deployments without `server.trusted_proxies` are unaffected. Upgrading needs no action.
