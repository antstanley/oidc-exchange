---
"@oidc-exchange/node": patch
---

Keep users signed in when signing a new access token fails

If the signing key was unavailable during a token refresh, for example because of an AWS KMS outage or a missing permission, the service retired the client's refresh token without sending it a new one. When the client tried again, that could look like a stolen token being reused, and the session was ended. The service now signs the access token first, so a signing failure no longer uses up the refresh token, and the client can try again with it once signing works.

If a client sends the same refresh token twice at nearly the same time, the second request is now more likely to get a `401 invalid_token`, most noticeably with AWS KMS. The session is not ended. The client should use the new refresh token from the request that succeeded.
