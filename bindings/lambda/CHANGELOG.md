# @oidc-exchange/lambda

## 0.8.0

### Patch Changes

- [#132](https://github.com/antstanley/oidc-exchange/pull/132) [`9ffe7aa`](https://github.com/antstanley/oidc-exchange/commit/9ffe7aacb81cb4a60c6cb978dd2003715a2a68d3) Thanks [@antstanley](https://github.com/antstanley)! - Handle hand-written and unusual Lambda events

  - An API Gateway REST event whose `requestContext` is `null` failed with a `TypeError` instead of being handled. Event detection now checks that the event and its `requestContext` are objects. An event that is `null` or not an object is still not an HTTP event, and the handler still rejects it.
  - An event with empty `multiValueHeaders` or `multiValueQueryStringParameters` (`{}`) lost its headers or query string, because the empty map was read instead of `headers` or `queryStringParameters`. The single-value map is now read when the multi-value one is empty.
  - A `null` value in a header or query map no longer makes the request fail.
  - Response header names are now lower-cased, so headers whose names differ only in case, such as `Vary` and `vary`, are returned as one header: one entry in `multiValueHeaders` (API Gateway REST and ALB), or one joined value in `headers` (HTTP API and function URLs, where `Set-Cookie` in any case still goes to `cookies`). The service itself only sends lower-case names, so its own responses do not change.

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

- Updated dependencies [[`719d911`](https://github.com/antstanley/oidc-exchange/commit/719d911c5e2359d0299d48092acbc2d25afa5da3), [`ff18d70`](https://github.com/antstanley/oidc-exchange/commit/ff18d70f8e56d70ef69b4f0cefac46c79ef3c6b7), [`3874cfd`](https://github.com/antstanley/oidc-exchange/commit/3874cfd639dd3083742c2e6904214ad04c3ceff5), [`d8b6c12`](https://github.com/antstanley/oidc-exchange/commit/d8b6c12165c18fd9157ecff98042f21f0b6455f2), [`39b1373`](https://github.com/antstanley/oidc-exchange/commit/39b1373c46eb705428d51b1202fc1c10eee9570f), [`5523a7b`](https://github.com/antstanley/oidc-exchange/commit/5523a7b65fa55fb7affff2dbae17dc40c3b4bcab), [`6b8b644`](https://github.com/antstanley/oidc-exchange/commit/6b8b6448f4b61e596cc04f85194125a9f70c9271), [`5312d6d`](https://github.com/antstanley/oidc-exchange/commit/5312d6d953cdbaec006cea78134bb5426ee9cda5), [`9f7b6b9`](https://github.com/antstanley/oidc-exchange/commit/9f7b6b9009cb94ab776aab764e6b87129c5db8e4), [`5523a7b`](https://github.com/antstanley/oidc-exchange/commit/5523a7b65fa55fb7affff2dbae17dc40c3b4bcab), [`ae81e68`](https://github.com/antstanley/oidc-exchange/commit/ae81e685a1536f25730d312542c11d28ee476843), [`73be6a5`](https://github.com/antstanley/oidc-exchange/commit/73be6a551598abc9657f486dd66e89e83db6d170), [`921cc6d`](https://github.com/antstanley/oidc-exchange/commit/921cc6d5059db895760ad248fc25d87dc5baade2), [`3b58fdf`](https://github.com/antstanley/oidc-exchange/commit/3b58fdf3da8bc5382e920b5d0f348e55b66db7be), [`3f5bf90`](https://github.com/antstanley/oidc-exchange/commit/3f5bf901d7ab9527cb3dcc90c8c5de5bf809aa92), [`02c189f`](https://github.com/antstanley/oidc-exchange/commit/02c189fc9efcc76d6be2fad2acfe5fb53ae19fe6), [`8222530`](https://github.com/antstanley/oidc-exchange/commit/822253031448b861b96ee564952b83fbd2bb15a0), [`de5638d`](https://github.com/antstanley/oidc-exchange/commit/de5638d99fa9ec503a29a98539bd00252e225867), [`4449d19`](https://github.com/antstanley/oidc-exchange/commit/4449d191476ff781e05ebcfc47372a5f4c2b6b33), [`ee17937`](https://github.com/antstanley/oidc-exchange/commit/ee1793760d0593eb036efccbbbc2add321af4fdb), [`2e5be44`](https://github.com/antstanley/oidc-exchange/commit/2e5be44d7c96d895416171750e9c1f3458770e49), [`661f875`](https://github.com/antstanley/oidc-exchange/commit/661f8750f9b6ba9287c092299ba9bd0486bc7f38), [`2e5be44`](https://github.com/antstanley/oidc-exchange/commit/2e5be44d7c96d895416171750e9c1f3458770e49), [`c999c42`](https://github.com/antstanley/oidc-exchange/commit/c999c4260c1f5f60c63d8e7265ea17a3be252170), [`46d0978`](https://github.com/antstanley/oidc-exchange/commit/46d09780ef5772f92b8e536c0809aa192303472c), [`9bc632f`](https://github.com/antstanley/oidc-exchange/commit/9bc632f359674d39d43d3beacecb674df5f3106f), [`c1dbe62`](https://github.com/antstanley/oidc-exchange/commit/c1dbe62379c0adb5203906d1517890952b5fa737), [`c284a20`](https://github.com/antstanley/oidc-exchange/commit/c284a20305d55157abda1f79fe58cf25d7b23340), [`42a080b`](https://github.com/antstanley/oidc-exchange/commit/42a080b8bdf98f5c04198b00b8f2e6c4c2feb474), [`30c366d`](https://github.com/antstanley/oidc-exchange/commit/30c366dde2e3ef0af1b8de58657cb81efca12198), [`e5a4dc3`](https://github.com/antstanley/oidc-exchange/commit/e5a4dc3f5024c4996729d854ef49f36aa0a44508), [`a7c729a`](https://github.com/antstanley/oidc-exchange/commit/a7c729a620c85d327243f43d713a59a67869f8ad), [`6dc6d0b`](https://github.com/antstanley/oidc-exchange/commit/6dc6d0b720865166af47709c4bb3a75836fde67f), [`837a910`](https://github.com/antstanley/oidc-exchange/commit/837a910479bc9409a7c7cec0c72b0c8b7920850a), [`1207e8b`](https://github.com/antstanley/oidc-exchange/commit/1207e8bb39caca5af4af97995d523440ee322266), [`11862aa`](https://github.com/antstanley/oidc-exchange/commit/11862aad09239864178ce27edd68c35e2df1786c), [`7689893`](https://github.com/antstanley/oidc-exchange/commit/768989362d5a1484e1b7ef0e468acf671782478d), [`e771a08`](https://github.com/antstanley/oidc-exchange/commit/e771a084f138bcb42768ef110b0829420d0e7209), [`e2a1196`](https://github.com/antstanley/oidc-exchange/commit/e2a1196180fd928b4bd196f01a279f78c9e1f060), [`16a79b5`](https://github.com/antstanley/oidc-exchange/commit/16a79b5ab2cab473021b820048ee51bb98de68a4), [`9c8d3b0`](https://github.com/antstanley/oidc-exchange/commit/9c8d3b051c278381794f3bea5901bf62952457f8), [`8ce0fe0`](https://github.com/antstanley/oidc-exchange/commit/8ce0fe09f1c5bf876826bee056a90d75f343051f), [`76d753c`](https://github.com/antstanley/oidc-exchange/commit/76d753c2890ef363b341236a714323de1e067e01)]:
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
