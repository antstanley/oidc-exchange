# @oidc-exchange/lambda

## 0.8.0

### Patch Changes

- [#105](https://github.com/antstanley/oidc-exchange/pull/105) [`2e5be44`](https://github.com/antstanley/oidc-exchange/commit/2e5be44d7c96d895416171750e9c1f3458770e49) Thanks [@antstanley](https://github.com/antstanley)! - Fix URL parameters behind Application Load Balancers on Lambda

  A load balancer passes URL parameters to a function still percent-encoded, and `@oidc-exchange/lambda` encoded them again. Behind a load balancer, any request with an encoded character in its URL parameters reached the service with the wrong value, such as the `redirect_uri` in a request to `/authorize`. They now arrive as the client sent them. API Gateway and function URLs were not affected.

  The `413` for an oversized request body now includes the `headers` field that AWS requires in responses to a load balancer.

- [#113](https://github.com/antstanley/oidc-exchange/pull/113) [`661f875`](https://github.com/antstanley/oidc-exchange/commit/661f8750f9b6ba9287c092299ba9bd0486bc7f38) Thanks [@antstanley](https://github.com/antstanley)! - Apply the per-address rate limits on Lambda

  `@oidc-exchange/lambda` never passed on the caller's address, so `rate_limit.per_ip` and `rate_limit.per_ip_failures` did nothing there. Behind API Gateway or a function URL they now apply, using the source address that AWS reports. New sessions and audit events also record that address.

  **Check this before you upgrade.** Unless you changed the defaults, each address can now make 60 requests and fail to sign in 10 times a minute. Above either limit, `/token`, `/revoke`, `/nonce`, `/authorize` and `/callback` answer `429 slow_down` until the minute ends, even to valid requests. Each running copy of the function counts separately.

  - **If your application's backend calls the function for its users,** they all share the backend's address and its limits. Raise `per_ip` and `per_ip_failures` to suit your traffic.
  - **If CloudFront or another proxy is in front of the function,** its clients share the proxy's address and its limits. Raise the limits, or set `server.trusted_proxies` and `server.trusted_proxy_hops` so that the service uses each client's own address.
  - **To keep the old behaviour,** set `per_ip` and `per_ip_failures` to `0` under `[rate_limit]`.

  A load balancer does not report the caller's address to a function, so the per-address limits still do nothing there.

  With `@oidc-exchange/node` nothing changes unless you pass the new optional `peerAddress` field to `handleRequest`. Set it to the address that connected to your server, such as `req.socket.remoteAddress`, to turn on the same limits.

- [#105](https://github.com/antstanley/oidc-exchange/pull/105) [`2e5be44`](https://github.com/antstanley/oidc-exchange/commit/2e5be44d7c96d895416171750e9c1f3458770e49) Thanks [@antstanley](https://github.com/antstanley)! - Return readable responses behind API Gateway REST APIs

  `@oidc-exchange/lambda` base64-encoded every response body. HTTP APIs, function URLs and load balancers decode it, but a REST API does so only if its `binaryMediaTypes` setting matches the request's `Accept` header, and by default that setting is empty. Clients of a REST API would then get base64 text instead of JSON. Text responses are now sent as plain text, so a REST API needs no extra setting.

  If you added `binaryMediaTypes` to work around this, you can keep it or remove it. If your own code calls the handler and reads `body`, check `isBase64Encoded` before decoding.

- Updated dependencies [[`5312d6d`](https://github.com/antstanley/oidc-exchange/commit/5312d6d953cdbaec006cea78134bb5426ee9cda5), [`ae81e68`](https://github.com/antstanley/oidc-exchange/commit/ae81e685a1536f25730d312542c11d28ee476843), [`73be6a5`](https://github.com/antstanley/oidc-exchange/commit/73be6a551598abc9657f486dd66e89e83db6d170), [`3b58fdf`](https://github.com/antstanley/oidc-exchange/commit/3b58fdf3da8bc5382e920b5d0f348e55b66db7be), [`3f5bf90`](https://github.com/antstanley/oidc-exchange/commit/3f5bf901d7ab9527cb3dcc90c8c5de5bf809aa92), [`4449d19`](https://github.com/antstanley/oidc-exchange/commit/4449d191476ff781e05ebcfc47372a5f4c2b6b33), [`2e5be44`](https://github.com/antstanley/oidc-exchange/commit/2e5be44d7c96d895416171750e9c1f3458770e49), [`661f875`](https://github.com/antstanley/oidc-exchange/commit/661f8750f9b6ba9287c092299ba9bd0486bc7f38), [`2e5be44`](https://github.com/antstanley/oidc-exchange/commit/2e5be44d7c96d895416171750e9c1f3458770e49), [`46d0978`](https://github.com/antstanley/oidc-exchange/commit/46d09780ef5772f92b8e536c0809aa192303472c), [`30c366d`](https://github.com/antstanley/oidc-exchange/commit/30c366dde2e3ef0af1b8de58657cb81efca12198), [`a7c729a`](https://github.com/antstanley/oidc-exchange/commit/a7c729a620c85d327243f43d713a59a67869f8ad), [`6dc6d0b`](https://github.com/antstanley/oidc-exchange/commit/6dc6d0b720865166af47709c4bb3a75836fde67f), [`837a910`](https://github.com/antstanley/oidc-exchange/commit/837a910479bc9409a7c7cec0c72b0c8b7920850a), [`1207e8b`](https://github.com/antstanley/oidc-exchange/commit/1207e8bb39caca5af4af97995d523440ee322266), [`11862aa`](https://github.com/antstanley/oidc-exchange/commit/11862aad09239864178ce27edd68c35e2df1786c), [`7689893`](https://github.com/antstanley/oidc-exchange/commit/768989362d5a1484e1b7ef0e468acf671782478d), [`e2a1196`](https://github.com/antstanley/oidc-exchange/commit/e2a1196180fd928b4bd196f01a279f78c9e1f060), [`16a79b5`](https://github.com/antstanley/oidc-exchange/commit/16a79b5ab2cab473021b820048ee51bb98de68a4), [`9c8d3b0`](https://github.com/antstanley/oidc-exchange/commit/9c8d3b051c278381794f3bea5901bf62952457f8), [`8ce0fe0`](https://github.com/antstanley/oidc-exchange/commit/8ce0fe09f1c5bf876826bee056a90d75f343051f)]:
  - @oidc-exchange/node@0.8.0

## 0.7.0

### Patch Changes

- Updated dependencies [[`971b18e`](https://github.com/antstanley/oidc-exchange/commit/971b18eb3a326ef537b7e1014a04e6131df557b2), [`7b46f34`](https://github.com/antstanley/oidc-exchange/commit/7b46f343b988f9f0f0126f6d5705125f8387ead4), [`4f18ba4`](https://github.com/antstanley/oidc-exchange/commit/4f18ba4df39a09498eb78e69c8c6eadec235efbf), [`b4a758e`](https://github.com/antstanley/oidc-exchange/commit/b4a758efa35d00e9cf78d53e4ec206b0ecda3494)]:
  - @oidc-exchange/node@0.7.0

## 0.6.0

### Patch Changes

- Updated dependencies [[`a309b93`](https://github.com/antstanley/oidc-exchange/commit/a309b9381693735a847826e930512ef8fe7e7dc8)]:
  - @oidc-exchange/node@0.6.0

## 0.5.1

### Patch Changes

- Updated dependencies [[`fc6dcbb`](https://github.com/antstanley/oidc-exchange/commit/fc6dcbb2387549967fdf073329a85dbd7323f491)]:
  - @oidc-exchange/node@0.5.1

## 0.5.0

### Patch Changes

- Updated dependencies [[`b7a6f89`](https://github.com/antstanley/oidc-exchange/commit/b7a6f89fafee971e0c52aaf3d2bb569f2d72806f)]:
  - @oidc-exchange/node@0.5.0
