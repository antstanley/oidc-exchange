---
"@oidc-exchange/node": patch
---

Keep users signed in when signing a new access token fails

If the signing key was unavailable during a token refresh, for example because of an AWS KMS outage or a missing permission, the service retired the client's refresh token without sending it a new one. When the client tried again, that could look like a stolen token being reused, and the session was ended. The service now signs the access token first, so a failed refresh leaves the refresh token valid and the client can try again once signing works.
