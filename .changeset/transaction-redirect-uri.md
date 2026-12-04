---
"@oidc-exchange/node": minor
---

Return the verified `redirect_uri` to your consent page

`GET /internal/oauth/transactions/{txId}` now includes `redirect_uri`, the address the user's browser is sent to once they approve or deny access. Show it on your consent page. The service has checked it against the addresses registered for the client, while `client_name`, `client_uri` and `logo_uri` don't prove who is asking. You can also check the `redirect_to` you get back from `/approve` or `/deny` against it before you redirect the browser.

If you validate this response against `schemas/internal-api.schema.json`, update your copy, because older copies reject the new field.
