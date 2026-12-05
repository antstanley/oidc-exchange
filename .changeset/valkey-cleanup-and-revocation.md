---
"@oidc-exchange/node": patch
---

With Valkey, keep the cleanup from failing or losing sessions, and report a revocation that succeeded

These fixes affect you only if you store sessions in Valkey or Redis.

- **The cleanup no longer fails when someone signs in.** After resetting the session counter, the cleanup read it back and stopped with an error if it had changed. A sign-in or sign-out at that moment changes it, so the cleanup could fail. It no longer reads the counter back.
- **A sign-out no longer misses a session stored during the cleanup.** The cleanup deleted a session family's index once it looked empty. A refresh or sign-in that added a session to the family at that moment lost it from the index, so ending the family left that session alive. Valkey already deletes an empty set itself, so the cleanup no longer does.
- **A revocation that deleted the session reports success.** If updating the session counter or the user's session index failed after the session was deleted, `/revoke` answered `503`. The client retried and was then told its token was unknown, and the audit log recorded a failure. Such a failure is now logged as a warning and repaired by the next cleanup.
- **Short-lived single-use records.** A nonce, assertion or code-redemption record that expired in less than a second, or had already expired, was refused with a store error. It is now stored to the millisecond, and a record that has already expired is accepted without writing anything, as the other stores do.
- **A malformed entry in a user's OAuth code index no longer stops approvals.** The approval now drops it.

**Upgrading needs no action.**
