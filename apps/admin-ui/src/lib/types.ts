// GENERATED FILE — do not edit.
// Source: schemas/internal-api.schema.json (run `pnpm generate`).

export type UserStatus = "active" | "suspended" | "deleted";
export interface User {
  /** Internal user ID (e.g., usr_01ARZ3NDEK...) */
  id: string;
  /** Provider subject claim or DID */
  external_id: string;
  /** Provider identifier (google, apple, atproto) */
  provider: string;
  email?: string | null;
  display_name?: string | null;
  /** Extensible key-value pairs for sync data */
  metadata?: Record<string, unknown>;
  /** Per-user private claims added to access token JWT, managed via the internal API */
  claims?: Record<string, unknown>;
  status: UserStatus;
  /** Optimistic-concurrency counter */
  version: number;
  created_at: string;
  updated_at: string;
}
export type SessionKind = "first_party" | "oauth_client";
export interface SessionLocation {
  city?: string;
  region?: string;
  country?: string;
}
export interface SessionSummary {
  /** Opaque; stable per family across rotation. */
  id: string;
  provider: string;
  session_kind: SessionKind;
  /** Effective audience: the current token.audience for first_party sessions, the bound resource URI for oauth_client sessions. */
  audience: string;
  /** OAuth 2.1 client identifier; null for first_party sessions. */
  client_id?: string | null;
  /** Optional OAuth 2.1 client display name; null for first_party sessions. */
  client_name?: string | null;
  /** Granted scopes; [] for first_party sessions. */
  scopes: Array<string>;
  user_agent?: string | null;
  ip_address?: string | null;
  location?: SessionLocation;
  created_at: string;
  expires_at: string;
}
export interface SessionsRevokedResponse {
  sessions_revoked: number;
}
export interface NarrowSessionScopesRequest {
  scopes: Array<string>;
}
export interface SessionList {
  sessions: Array<SessionSummary>;
}
export interface NewUser {
  external_id: string;
  provider: string;
  email?: string;
  display_name?: string;
}
export interface UserPatch {
  email?: string | null;
  display_name?: string | null;
  metadata?: Record<string, unknown>;
  /** Replaces the user's whole claims map. */
  claims?: ClaimsMap;
  status?: UserStatus;
}
export type ClaimsMap = Record<string, unknown>;
export interface UserPage {
  users: Array<User>;
  next_cursor: string | null;
}
export type UserCountsRecount = "running" | "needed";
export interface Stats {
  users: { total: number; active: number; suspended: number; deleted: number; recount?: UserCountsRecount };
  sessions: { active: number };
}
export type OperatorAuthMechanism = "mtls" | "operator_token" | "shared_secret";
export interface OperatorPrincipal {
  /** Certificate subject, operator-token sub, or the reserved literal 'unattributed' */
  id: string;
  mechanism: OperatorAuthMechanism;
}
export interface OAuthTransactionDetailsResponse {
  tx_id: string;
  /** The user the upstream login authenticated. */
  user_id: string;
  email?: string | null;
  display_name?: string | null;
  client_id: string;
  client_name: string;
  client_uri?: string | null;
  logo_uri?: string | null;
  /** The verified address the browser is sent to with the decision. Show it on the consent screen. */
  redirect_uri: string;
  /** The RFC 8707 resource URI the client asked for. */
  resource: string;
  /** Scopes the client named at /authorize; [] when it sent no scope. */
  requested_scopes: Array<string>;
  /** SHA-256 hex of the consent cookie value bound to this transaction. */
  nonce_hash: string;
  expires_at: string;
}
export interface OAuthApproveRequest {
  nonce: string;
  approved_scopes: Array<string>;
}
export interface OAuthApproveResponse {
  /** The opaque id of the session the code will create; the same id listUserSessions returns and revokeUserSession accepts. */
  session_id: string;
  /** Client redirect_uri carrying code, optional state, and iss; send the browser here. */
  redirect_to: string;
}
export type OAuthDenyError = "access_denied" | "invalid_scope" | "server_error" | "temporarily_unavailable";
export interface OAuthDenyRequest {
  nonce: string;
  error?: OAuthDenyError;
  /** Printable ASCII excluding the double quote and backslash. */
  error_description?: string | null;
}
export interface OAuthDenyResponse {
  /** Client redirect_uri carrying error, optional error_description, optional state, and iss; send the browser here. */
  redirect_to: string;
}
export type UserRecountState = "running" | "complete" | "needed" | "idle";
export interface UserRecount {
  state: UserRecountState;
  /** Users this step looked at. */
  examined: number;
  /** Users this step added to the counts. */
  counted: number;
}
export interface ErrorResponse {
  error: string;
  error_description?: string;
}
