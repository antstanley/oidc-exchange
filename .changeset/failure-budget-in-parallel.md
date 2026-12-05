---
"@oidc-exchange/node": patch
---

Count requests that are still running against the failed sign-in budget

`rate_limit.per_ip_failures` limits how many sign-ins and refreshes from one address can fail in a window. The service checked the budget before a request and counted a failure after it. Requests sent at the same moment were all checked before any of them had failed, so an address could make up to `per_ip` guesses at once instead of `per_ip_failures`.

Each request now holds one unit of the budget while it runs, and gives it back when it ends unless it failed. Once the failures counted and the requests still running reach `per_ip_failures`, the next request from that address gets `429 slow_down` with `Retry-After: 1`. One address can therefore run at most `per_ip_failures` (10 by default) sign-ins, refreshes and other throttled requests at the same moment. Failures already counted in the window lower that number further. A request refused this way is not counted as a failure. If an application backend sends more than that in parallel from one address, raise `per_ip_failures`.

`Retry-After` is now rounded up to whole seconds, on the public routes and for operator sign-ins. A client that waited as long as it was told could be refused again for the last fraction of a second.

If you implement the `RateLimiter` port yourself, nothing breaks: the new `reserve` and `release` methods default to the old behaviour, in which parallel requests can still overspend the budget. A limiter that wraps another one must forward both methods, or the wrapped limiter holds nothing.
