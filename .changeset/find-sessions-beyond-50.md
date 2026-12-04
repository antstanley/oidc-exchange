---
"@oidc-exchange/node": patch
---

Revoke and narrow any of a user's sessions, not just the newest 50

If a user had more than 50 live sessions, the service could not find the older ones by their session ID, so requests to end or restrict them did nothing:

- `DELETE /internal/users/{id}/sessions/{sessionId}` returned `404`, and the session stayed live.
- `PATCH /internal/users/{id}/sessions/{sessionId}/scopes` returned `404`, and the session kept its old scopes.
- `POST /revoke` with an OAuth client's access token returned its usual `200`, and the session stayed live.

All three now search every live session the user has.

**Check this after you upgrade.** That `404` looked the same as the one for a session that has already ended, so your application may have treated the session as ended or restricted when it was not. If any of your users could have had more than 50 live sessions, repeat those requests for them, or end all of a user's sessions with `DELETE /internal/users/{id}/sessions`.

`GET /internal/users/{id}/sessions` still returns the newest 50. Ending all of a user's sessions, ending all sessions of one kind, and revoking with a refresh token were not affected.
