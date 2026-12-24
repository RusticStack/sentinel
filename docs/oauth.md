# OAuth authorization server

Sentinel is its own OAuth 2.0 authorization server for its API and remote MCP endpoint. The CLI (`sentinel auth login`), MCP clients, and agents sign in through it instead of pasting long-lived `sntl_` credentials; the result is a **grant** — one refresh-token family bound to an account, a client, a scope set, an optional tenant/repository narrowing and an audience — from which short-lived access tokens are minted. Service accounts receive grants the same way. Remote MCP uses its own resource indicator and audience; see [MCP](mcp.md#streamable-http).

Implemented in `sentinel-core::auth` (`Scopes`, `Audience`), `sentinel-auth::oauth` (token text forms, PKCE, user codes, loopback redirects), `sentinel-protocol::oauth` (wire types), `sentinel-store::oauth` (migration 30, grants and tokens) and `sentinel-api` (`oauth/` router, bearer authentication and scope checks). The API routes it protects are in [API](api.md); the CLI side is in [CLI](cli.md).

## Issuer and metadata

The issuer is `public_url` from the server configuration ([configuration](configuration.md)), or `http://{api_listen}` without it — correct only for direct loopback use. Every endpoint is the issuer plus a fixed path, and every URL the server hands out — metadata endpoints, `verification_uri`, the pages' form targets and the embedded sign-in's `fetch` — is built from the issuer, so an issuer with a path (`https://ci.example.com/sentinel`) keeps every link inside its mount. A request forwarded with the issuer's path still on it (`/sentinel/device`) is routed as if the proxy had stripped it. For a path-carrying issuer the metadata documents are also served at their RFC 8414 §3.1 / RFC 9728 §3.1 locations, with the well-known segment between host and path (`/.well-known/oauth-authorization-server/sentinel`, `/.well-known/oauth-protected-resource/sentinel/api/v1`); a proxy must forward those host-root paths to Sentinel for generic clients to find them, while the CLI reads `{issuer}/.well-known/oauth-authorization-server`, which works through the mount:

| Path | Method | Auth | Answers |
|---|---|---|---|
| `/.well-known/oauth-authorization-server` | GET | none | RFC 8414 metadata: `issuer`, authorization/token/revocation/device endpoints, `registration_endpoint` only while policy allows DCR, `response_types_supported ["code"]`, `response_modes_supported ["query"]`, the three grant types, `code_challenge_methods_supported ["S256"]`, `token_endpoint_auth_methods_supported ["none"]`, `revocation_endpoint_auth_methods_supported ["none"]`, the ten scopes, `client_id_metadata_document_supported` per policy, `authorization_response_iss_parameter_supported: true` |
| `/.well-known/oauth-protected-resource/api/v1` | GET | none | RFC 9728: `resource` = `{issuer}/api/v1`, `authorization_servers [issuer]`, the scopes, `bearer_methods_supported ["header"]` |
| `/.well-known/oauth-protected-resource/mcp` | GET | none | RFC 9728 for `{issuer}/mcp`; MCP scope list and bearer header support |
| `/oauth/token` | POST | public client (`client_id`) | `refresh_token` grant (below); `authorization_code` and `urn:ietf:params:oauth:grant-type:device_code` |
| `/oauth/register` | POST | none | RFC 7591 registration for public MCP authorization-code clients, while policy is `open`; otherwise `403 access_denied` |
| `/oauth/revoke` | POST | public client | RFC 7009: either token kind revokes its whole grant; always `200` |
| `/oauth/authorize` | GET, POST | session cookie | consent |
| `/oauth/device_authorization` | POST | public client | device request |
| `/device` | GET, POST | session cookie | enter and approve a user code |
| `/mcp` | POST, DELETE | MCP-audience bearer token | pinned Streamable HTTP transport; GET returns 405 ([MCP](mcp.md#streamable-http)) |

Metadata members only ever become optional or are added: a client reads `registration_endpoint` and `client_id_metadata_document_supported` as absent/false when an older controller omits them.

Only public clients exist; there are no client secrets. Migration 30 seeds the first-party API client `sentinel-cli` (loopback redirects to `/callback`, device flow allowed, every API scope). Migration 42 adds separate public MCP client records for Dynamic Client Registration (DCR) and Client ID Metadata Documents (CIMD); registering an OAuth client does not create a Sentinel user, add tenant membership, or issue a grant.

### MCP client registration and metadata discovery

**Instance policy.** Which registration mechanisms exist is a deployment setting (`deployment_policy.oauth_client_registration`, migration 43), changed host-locally with `sentinel admin policy set --data-dir <PATH> --oauth-client-registration off|metadata|open` (stepped-up platform administration in the store API) and audited as `PolicyChanged`:

| Mode | Client ID Metadata Documents | RFC 7591 DCR |
|---|---|---|
| `off` | refused before any fetch | `403 access_denied` |
| `metadata` (default) | accepted | `403 access_denied` |
| `open` | accepted | accepted, anonymously |

The default follows the MCP 2025-11-25 authorization profile, which prefers CIMD, and keeps anonymous callers from writing anything: a CIMD client is only fetched and stored for a signed-in account. The authorization-server metadata follows the live policy — `registration_endpoint` is present only in `open`, and `client_id_metadata_document_supported` is `true` in `metadata` and `open`. Turning a mechanism off stops new registrations through it; clients already registered keep working until disabled or reclaimed.

`POST /oauth/register` (policy `open`) accepts at most 16 KiB of JSON. It registers a public MCP client only: `grant_types` may be omitted (RFC 7591's default, `authorization_code`) or must include `authorization_code` and name only advertised grants — `refresh_token` and the device grant are accepted, the device grant is never issued to a registered client, and the `201` answer states the effective `["authorization_code","refresh_token"]` (RFC 7591 §3.2.1: every code exchange returns a refresh token). `response_types` may only name `code`, `token_endpoint_auth_method` must be `none`, PKCE S256 is enforced, there may be at most 16 redirect URIs, no client secret is accepted, and a `client_name` equal to a provisioned client's (such as "Sentinel CLI", ignoring ASCII case) is refused. Redirects are HTTPS domain URIs in canonical spelling (a URI the URL parser would rewrite — tabs or line breaks stripped, an uppercase host, a bare host without a path — is refused, not stored as something else), matched exactly, or HTTP loopback URIs on `127.0.0.1`, `[::1]` or `localhost` with an optional port: RFC 8252 §7.3 requires any port at request time, so a loopback redirect is stored without its port and matches on any port with the same host and path (`localhost` never matches `127.0.0.1`). Non-loopback HTTP, URI userinfo, query and fragment are refused. The registered client is bound to `{issuer}/mcp`, cannot use the device grant, and cannot exceed `runs:read`, `runs:write`, `logs:read`, and `secrets:metadata`. Registrations are independent of local user enrollment and tenant approval; each user separately signs in and consents to a grant.

**Bounds and reclamation.** The deployment holds at most 512 *enabled* DCR/CIMD registrations, one registering address (IPv4 address or IPv6 /64, stored only as a 16-byte BLAKE3 prefix) at most 16 of them (`429 temporarily_unavailable` past it). At the 512 cap the oldest registration that holds no grant and no code and is at least 15 minutes old is evicted for the newcomer; only when none qualifies is the answer `503 temporarily_unavailable`. The maintenance tick deletes every registration that holds no grant or code once it is 24 hours old — one that never completed a sign-in, or whose last grant ended and was purged — together with its redirects; a disabled CIMD client is kept so its document cannot re-register it. So a flood can delay onboarding but cannot lock it out, and recovery never needs SQL:

```sh
sentinel admin oauth-client list    --data-dir <PATH>
sentinel admin oauth-client disable --data-dir <PATH> --client m_… # or a CIMD URL; revokes its grants
sentinel admin oauth-client enable  --data-dir <PATH> --client m_…
```

**Client ID Metadata Documents.** CIMD client IDs must be canonical HTTPS document URLs with a non-root path, no userinfo, query, fragment or explicit port. The document must name the exact URL as `client_id`, a bounded `client_name`, and the allowed `redirect_uris`; `grant_types`, `response_types` and `token_endpoint_auth_method` are optional and follow the DCR rules above, and an optional `scope` may name only MCP scopes. A CIMD client is only ever addressed by its URL: its internal `c_…` key is refused at `/oauth/authorize`, so a withdrawn document or redirect cannot keep working past the cache lifetime. **The document is fetched only for a signed-in account**: an anonymous authorization request naming a URL gets the sign-in page and makes no outbound call. A fetch passes the per-client metadata budget (below) and takes the metadata fetch slot (`sentinel_api::OUTBOUND`; GitHub sign-in's code exchange has a slot of its own, so metadata fetches cannot make sign-in busy); a request past it gets a `503` page with `retry-after: 2`, never a queue, so however many callers ask, at most one handler permit waits on a metadata host. Retrieval verifies TLS, bypasses configured proxies, follows no redirects, rejects DNS answers that include any non-public address and pins the vetted addresses for the connection, through one agent built once per process. Requests have a 2 s total timeout (1 s DNS), 16 KiB response-header limit and 64 KiB body limit; only HTTP 200 `application/json` is accepted. Metadata is cached in memory for its Cache-Control lifetime (default 60 s, maximum 1 hour), with at most 256 cache entries. Client policy, disabled status, consent, scopes, resource audience, and redirect matching are checked again when used. No metadata-supplied configuration or parser payload is echoed in errors.

**Consent.** A registered client's consent page says it is a third-party application whose name and details were supplied by whoever registered it and are not verified by the deployment, and shows prominently where the browser will be sent (the redirect's origin). See [MCP client support](mcp.md#client-registration-and-conformance) for the client profiles and the conformance coverage.

The `/oauth/*` endpoints take `application/x-www-form-urlencoded` bodies of at most 8 KiB (`MAX_OAUTH_FORM_BYTES`; larger is `413 invalid_request`); a repeated parameter is `invalid_request`, an empty value counts as absent (RFC 6749 §3.1). They answer the RFC 6749 error shape `{"error", "error_description"}` — `invalid_client` is 401, `server_error` 500, `temporarily_unavailable` 503, everything else 400 — never `sentinel.error/1`, and every answer carries `cache-control: no-store` and `pragma: no-cache`. The `resource` parameter must match its OAuth client flow: `{issuer}/api/v1` for API clients or `{issuer}/mcp` for remote MCP clients (`invalid_target`). The server stores that resource on the grant and requires it again for MCP refresh.

**Admission.** Unauthenticated OAuth requests are admitted per client first and then under a deployment-wide ceiling, in separate budgets, so one client flooding one endpoint spends its own allowance and never anyone else's refresh (`oauth/limit.rs`):

| Budget | Endpoints | Per client | Ceiling |
|---|---|---|---|
| token | `/oauth/token` (refresh, code exchange, device polling) | 10/s, burst 20 | 20/s, burst 40 |
| begin | `/oauth/revoke`, `/oauth/device_authorization` | 5/s, burst 10 | 20/s, burst 40 |
| device | `/oauth/device_authorization`, in addition | burst 8, then 1 per 30 s | none |
| registration | `/oauth/register` | 2/s, burst 5 | 10/s, burst 20 |
| metadata | CIMD document fetches (signed-in authorize) | burst 4, then 1 per 5 s | 10/s, burst 20 |

The device bucket bounds one client's share of the deployment's pending device requests to about 28 over a request's ten-minute life. Beyond any bucket the answer is `503 temporarily_unavailable` with `retry-after: 1`, and a client refused by its own bucket spends nothing from the ceiling. Buckets are GCRA (one arrival time each, exact at any arrival rate). A client is its IP address — an IPv6 client its /64 — except that a request arriving from a configured `trusted_proxies` network (loopback only by default; [configuration](configuration.md)) is counted under the last `X-Forwarded-For` address; configure the proxy to set that header, or every client behind it shares one allowance. Any other request — from the internet or from a neighbouring private host reaching `api_listen` directly — is keyed by its own address whatever it sends. At most 4096 clients are tracked per budget; a full map drops clients whose buckets have refilled (at most one sweep a second) and otherwise counts new clients in one shared overflow bucket at the per-client rate, so memory stays bounded.

## Tokens, scopes and lifetimes

Every token is a 256-bit opaque secret stored only as its BLAKE3 digest, behind a kind prefix; none has the 69-character shape of a `sntl_` API credential, so each kind is refused wherever another is expected before any lookup:

| Kind | Text | Presented to | Life |
|---|---|---|---|
| access token | `sntl_at_` + 64 hex (72) | `Authorization: Bearer` on `/api/v1` | 10 min (`ACCESS_LIFETIME_MS`), capped by the grant |
| refresh token | `sntl_rt_` + 64 hex | `/oauth/token`, `/oauth/revoke` only | 30 days idle (`REFRESH_IDLE_MS`), capped by the grant; a service grant's lives as long as the grant |
| authorization code | `sntl_ac_` + 64 hex | the token endpoint, once | 60 s (`CODE_LIFETIME_MS`) |
| device code | `sntl_dc_` + 64 hex | the token endpoint, by the polling client | 10 min (`DEVICE_LIFETIME_MS`); poll interval 5 s, `slow_down` adds 5 s |
| user code | 8 of `BCDFGHJKLMNPQRSTVWXZ`, shown `XXXX-XXXX` | a person, on `/device` | the device request's |

A grant's absolute life is at most 90 days (`GRANT_MAX_MS`; browser and device logins get exactly that, service grants default to 30 days within 1 hour..90 days). The database refuses a longer one.

Scopes are stored bits (`sentinel_core::auth::Scopes`) and a ceiling on the account's permissions, never authority of their own:

| Bit | Scope | Permission ceiling |
|---|---|---|
| 1 | `runs:read` | read |
| 2 | `runs:write` | run |
| 4 | `logs:read` | read |
| 8 | `artifacts:read` | read |
| 16 | `cache:read` | read |
| 32 | `cache:write` | run |
| 64 | `secrets:metadata` | read |
| 128 | `secrets:write` | write secrets |
| 256 | `tenant:admin` | tenant admin (never for a service principal) |
| 512 | `platform:admin` | platform admin (only a super admin; dropped at authentication once demoted; a bearer never steps up) |
| 1024 | `artifacts:write` | run |
| 2048 | `ai:context` | read (never implied by a permission) |

`ai:context` reads an attempt's AI evidence bundle ([AI assistance](ai.md#who-may-read-a-bundle)) and is unlike every other scope in one way: `Scopes::from_permissions` never grants it, so a browser session, an `sntl_` credential and the CLI's default token do not hold it however much they may read. It counts as `read` for a repository decision, and only a grant that names it (or a client capped to include it) carries it; the shipped `sentinel-cli` client, capped at every scope that existed when it was seeded, does not, so the AI service is granted through its own client.

`artifacts:write` lets a client attach files to a run it may operate on ([API](api.md#routes), [storage](storage.md#artifact-records)). Migration 73 makes it grantable through OAuth: every stored scope column (`oauth_clients.max_scopes` and the `scopes` of grants, codes, device codes and access tokens) holds any scope set a `Scopes` can be, bounded at `0xFFFF_FFFF` rather than at the 1023 migration 30 set, so a client cap, an authorization code, a device authorization, the grant it becomes and its access tokens all carry it. A bit `Scopes` does not define is refused on every read (`Scopes::from_bits`) and on every request by name, so the wider column grants no authority; the client cap still decides who may request the bit. The shipped `sentinel-cli` client is capped at every scope, so the CLI receives through OAuth the artifact authority an `sntl_` API credential or a browser session carries from live permissions (the `run` permission implies it). A registered MCP client's cap may include `artifacts:read` (bit 8), which migration 42's mask refused.

The CLI asks for `runs:read runs:write logs:read artifacts:read cache:read` by default (`Scopes::CLI_DEFAULT`). The audience (`Audience::Api` = 1, `{issuer}/api/v1`) or MCP resource (`{issuer}/mcp`) is stored with every grant, code and device request; MCP uses resource code 2.

## Access tokens on the API

`sentinel-api::auth::identify` classifies the `Authorization` header by shape (`sentinel_auth::oauth::bearer`): `sntl_` goes to `tokens::authenticate`, `sntl_at_` to `oauth::authenticate_access`, anything else — refresh tokens, codes, `gho_…`/`ghp_…`/`github_pat_…`, bare hex — is `401` without a lookup. `authenticate_access` is ONE statement: a primary-key probe on the token, the grant by its key and the account by its key; expiry, revocation, the audience, the account's live state and a service principal's home tenant are its predicates, and nothing is written per request. The effective scopes are the token's ∩ the grant's (minus `platform:admin` unless the account is still a super admin), the principal's permissions are their ceiling, and the grant's tenant/repository narrowing becomes the principal's. Every repository and tenant decision stays the live store check it is for sessions.

Every `/api/v1` route requires a scope ([API](api.md#routes)); a missing one is `403 forbidden` with `details.scope` and `WWW-Authenticate: Bearer error="insufficient_scope", scope="…"`. Every `401` carries `WWW-Authenticate: Bearer realm="sentinel", resource_metadata="{origin}/.well-known/oauth-protected-resource{issuer path}/api/v1"` (the RFC 9728 §3.1 location; for an issuer without a path, `{issuer}/.well-known/oauth-protected-resource/api/v1`), plus `error="invalid_token"` when a token was presented. A `401` means the credential was judged and refused: when the store is too busy to check it (every reader taken) the answer is `429 rate_limited` with `details.retry_after_ms` and no challenge, and a store fault is `500 internal`, so a client never spends its refresh token because the server was overloaded. Sessions and `sntl_` credentials carry the scopes their permissions imply, so their authority is unchanged. `GET /api/v1/me` reports `via: "oauth"`, the `scopes`, the `grant` and the token's `expires_ms`.

## Refresh and rotation

`grant_type=refresh_token` with `client_id`, `refresh_token` and optionally `scope` (a narrowing for this access token; widening is `invalid_scope` and spends nothing). One writer transaction:

1. The presented token is looked up with its grant and account. Unknown, revoked or expired grant, inactive account or another client's token: `invalid_grant`, nothing written.
2. A live token (not rotated, not superseded, idle expiry ahead) rotates: it is marked rotated, generation `g+1` is minted with `parent = g`, and the grant's `last_used_ms` moves.
3. **Lost response.** A token rotated at most 60 s ago (`ROTATION_GRACE_MS`) whose one and only successor was never used and never superseded recovers once: the successor is superseded and its access token deleted, and a new successor is minted.
4. **Replay.** Any other reuse — after the grace window, after the successor was used, of a superseded token, or a third presentation of the same token (its first successor is now superseded, so it has already been recovered) — revokes the whole grant (reason 2), audits `OAuthRefreshReplay`, and answers `invalid_grant`.

Two machines sharing one profile will therefore revoke it; the CLI serializes refresh across processes on one machine with a lock ([CLI](cli.md)). A rotated token's row is kept a day (`ROTATED_RETENTION_MS`). After that a replay is still recognized for the life of the grant: every refresh token of a grant begins with the same random half, whose digest the grant keeps (`refresh_family`, migration 92), so a token without a row but with a live family revokes the grant and is audited like any replay. The halves that differ carry 128 random bits, so one token says nothing about its successor. `POST /oauth/revoke` finds the grant the same way.

The answer is `{access_token, token_type: "Bearer", expires_in, refresh_token, scope, sentinel_grant: "grt_…", sentinel_refresh_expires_in}` (`TokenResponse`, whose `Debug` redacts both tokens).

## Authorization code flow

Browser sign-in for public clients (RFC 6749 §4.1 with PKCE, RFC 8252 loopback redirects, RFC 9207 `iss`). Implemented in `sentinel-store::oauth::code` and `sentinel-api::oauth::code` (the page in `code/consent.rs`).

**`GET /oauth/authorize`** takes a percent-encoded query (a repeated parameter is malformed). It is checked in this order:

0. Without a browser session, a `client_id` that is a metadata-document URL gets the sign-in page (step 3) at once: nothing is fetched or stored for an anonymous request.
1. `client_id` must name an enabled client and `redirect_uri` must be one it may use: `http://127.0.0.1:PORT/callback` or `http://[::1]:PORT/callback` for the loopback CLI client (explicit port; no `localhost`, `https`, userinfo, query or fragment), an exact registered HTTPS URI, or a registered loopback URI on any port. Otherwise the answer is a `400` **error page with no `location`** — an untrusted redirect is never followed.
2. For a registered (DCR/CIMD) client without a browser session, the sign-in page comes next and nothing below is answered by redirect (RFC 9700 §4.11.2: authenticate the user before redirecting to a URI a third party registered, or `/oauth/authorize` is an open redirector). For the first-party CLI, and for every client once signed in, every refusal is a `303` to `redirect_uri` with `error`, `error_description`, `iss` (the issuer) and `state` (when one was given): `response_type` must be `code` (`unsupported_response_type`); `state` is required, 1–512 bytes; `code_challenge_method` must be `S256` (`plain` and absence are refused) and `code_challenge` a 43-character S256 challenge (`invalid_request`); `scope` defaults to `CLI_DEFAULT` ∩ an API client's ceiling or read-only `MCP_DEFAULT` ∩ an MCP client's ceiling, and an unknown scope, an empty set or one beyond the ceiling is `invalid_scope`; `resource`, when given, must match the client's `{issuer}/api/v1` or `{issuer}/mcp` resource (`invalid_target`).
3. Without a browser session the page offers the embedded password sign-in (it posts to `{issuer}/api/v1/login` and reloads the same URL); nothing is stored and no cookie is set by the authorize endpoint itself. Bearer credentials never drive consent.
4. `platform:admin` from an account that is not a super admin is `invalid_scope`.
5. The consent page names the client (for a registered client, with a "third-party application, not verified by this deployment" notice and the redirect's origin in bold), the deployment's issuer, the signed-in account, each requested scope in plain words (a warning on `tenant:admin` and `platform:admin`) and the redirect target, and offers a tenant selector (all tenants, or one of the account's active memberships, at most 100) and an optional repository name within it. A request for `tenant:admin` or `platform:admin` also needs a fresh [step-up](step-up.md): a session without one gets a proof field on the page (authenticator or recovery code, or the password when no factor is enrolled), and an approval without an accepted proof answers `403` with the page again and issues nothing.

Consent is stateless: every request parameter rides in hidden fields with a form token (`cookie::form_token`, BLAKE3 keyed by a per-process key over the session's CSRF digest). **`POST /oauth/authorize`** refuses a present `Origin` other than the issuer's origin (`403` page), a missing session (`401` page) and a missing or foreign form token (`403` page) before anything else (the `Origin` refusal stays although `SameSite=Strict` already keeps the cookie off a cross-site `POST`, so the check does not rest on the cookie rule alone), then re-validates every parameter exactly as `GET` does. `decision=deny` audits `OAuthConsentDenied` and redirects `error=access_denied`. `decision=approve` resolves the optional tenant and repository (a repository without a tenant, or a name that is not a repository of that tenant the account can see — absent, or in a tenant it is not a member of, alike — re-renders the page with a notice) and calls `approve`, which re-checks every term in one statement inside the writer: the account is an active human, `platform:admin` only for a super admin, either administrative scope only with a fresh step-up (the page shows the same proof field as the consent page, and a refusal for want of it leaves the request pending and counts as no wrong code), the tenant an active membership, the repository owned by it, the scopes within the client's ceiling, the redirect still allowed. A refusal there redirects `access_denied` (eligibility) or `invalid_request`. Success is `303` to `redirect_uri?code=sntl_ac_…&state=…&iss=…`. Restarting the controller invalidates open consent pages (the form key is per process).

**Codes** are 256-bit secrets stored as their digest with the client, the exact redirect URI, the challenge, the account, scopes, narrowing and audience; they live 60 s. **`grant_type=authorization_code`** at `/oauth/token` takes `client_id`, `code`, `redirect_uri` and `code_verifier` (a missing one is `invalid_request`). The code is consumed by the same statement that reads it (`UPDATE … RETURNING`), so only the first presentation can succeed; every failure after the lookup — expired, another client, another redirect URI, a wrong or malformed verifier, an account suspended since approval — still spends it. Success inserts a kind-1 grant (`LOGIN_GRANT_MS`, the code's terms; the grant trigger re-checks the account), mints generation 1, links the code to the grant and audits `OAuthGrantIssued`; the answer is the ordinary `TokenResponse`. Presenting a spent code again is a **replay**: the grant it produced is revoked (reason 3, so its access and refresh tokens stop working at once), `OAuthCodeReplay` is audited, and the answer is `invalid_grant` like every other failure. No separate client capability gates this grant: a client can only hold a code issued to a redirect it may use.

Tests: `crates/sentinel-store/tests/oauth_code.rs` (approval and exchange mint a kind-1 grant with its narrowing; expiry; replay revokes and audits; wrong verifier, redirect or client are invalid and spend the code; tenant, repository, platform, ceiling and redirect refusals; pending and suspended accounts can neither approve nor redeem; denial audited), the query-plan unit test in `sentinel-store::oauth::code`, and `crates/sentinel-api/tests/oauth_code.rs` (a ureq "browser" with a password session: sign-in page without a cookie, error pages without `location`, error redirects with `state` and `iss`, form-token/session/`Origin` refusals, tampered hidden fields re-validated, deny, approve with tenant and repository narrowing, one exchange then `invalid_grant` and a dead access token, page security headers).

## Revocation

`POST /oauth/revoke` with `client_id` and `token` (either kind; `token_type_hint` is ignored) revokes the token's grant (reason 1) and answers `200 {}` whether or not the token was known, malformed or another client's. Grants are also revoked in the same transaction as the decisions that end their authority: account suspension (`local_auth::set_active`), rejection (`registration::reject`), password change and host-local recovery (reason 4); removal of a membership revokes the grants narrowed to that tenant (reason 5); tenant suspension revokes every grant narrowed to the tenant, service grants included (reason 6, counted in `Suspension::tokens_revoked`); an owner or administrator revoking by handle is reason 7. Revocation is final: the database refuses to clear or rewrite it.

Expired and revoked rows are purged in bounded batches by the server's ten-minute maintenance tick (`oauth::purge_expired`, beside the session, API-credential and sign-in purges); nothing depends on the purge for correctness. Session-minted service grants retain the session's public identifier after that session is purged, so logout-all still revokes them; legacy grants without that provenance retain the timestamp-window fallback ([step-up](step-up.md#service-credentials-minted-by-a-session)).

## Store API (`sentinel_store::oauth`)

The store contract. `pub(crate)` items are for the sibling modules `code.rs`, `device.rs` and `service.rs`.

```rust
// constants: ACCESS_LIFETIME_MS, REFRESH_IDLE_MS, GRANT_MAX_MS, LOGIN_GRANT_MS (= GRANT_MAX_MS),
// CODE_LIFETIME_MS, DEVICE_LIFETIME_MS, DEVICE_INTERVAL_MS, SLOW_DOWN_STEP_MS, ROTATION_GRACE_MS,
// SERVICE_DEFAULT_MS, SERVICE_MIN_MS, SERVICE_MAX_MS, MAX_PENDING_DEVICE: usize, ROTATED_RETENTION_MS
pub mod reason { LOGOUT = 1, REFRESH_REPLAY = 2, CODE_REPLAY = 3, ACCOUNT = 4, MEMBERSHIP = 5, TENANT = 6, ADMIN = 7 } // u8 consts
#[repr(u8)] pub enum GrantKind { Code = 1, Device = 2, Service = 3 }   // from_code, as_str
pub struct Client { pub id: String, pub display_id: String, pub name: String, pub first_party: bool, pub loopback: bool,
                    pub redirect_path: Option<String>, pub device: bool, pub max_scopes: Scopes, pub resource: Audience }
pub struct ClientSpec<'a> { pub id: &'a str, pub name: &'a str, pub first_party: bool, pub loopback: bool,
                            pub redirect_path: Option<&'a str>, pub device: bool, pub max_scopes: Scopes }
pub fn client(conn: &Connection, client_id: &str) -> Result<Client>                 // NotFound: unknown/disabled
pub fn redirect_allowed(conn: &Connection, client: &Client, uri: &str) -> Result<bool> // loopback rule or exact row
pub fn register_client(store: &Store, spec: &ClientSpec<'_>, redirects: &[&str]) -> Result<()> // trusted
pub struct NewGrant<'a> { pub user: UserId, pub client_id: &'a str, pub kind: GrantKind, pub scopes: Scopes,
  pub tenant: Option<TenantId>, pub repo: Option<RepoId>, pub audience: Audience,
  pub name: Option<&'a str>, pub lifetime_ms: i64, pub created_by: Option<UserId>,
  pub created_session: Option<SessionId> }   // Clone + Copy; service grants only
pub(crate) fn insert_grant(tx: &Transaction<'_>, g: &NewGrant<'_>, now: UnixMillis) -> Result<GrantId>
    // validates shape (InvalidInput), the insert trigger refuses ineligible terms as Forbidden; does NOT audit
#[derive(Debug)] pub struct Minted { pub grant: GrantId, pub access: Secret, pub access_expires: UnixMillis,
  pub refresh: Secret, pub refresh_expires: UnixMillis, pub scopes: Scopes }
pub(crate) fn mint(tx: &Transaction<'_>, grant: GrantId, scopes: Scopes, now: UnixMillis) -> Result<Minted>
    // generation 1; NotFound if the grant is revoked/expired; InvalidInput("scope") unless ∅ ≠ scopes ⊆ grant
pub struct Authenticated { pub grant: GrantId, pub principal: Principal, pub scopes: Scopes, pub expires: UnixMillis }
pub fn authenticate_access(conn: &Connection, presented: &Secret, audience: Audience, now: UnixMillis) -> Result<Authenticated>
#[derive(Debug)] pub enum RefreshError { Invalid, Replay, InvalidScope, Store(Error) }
pub fn refresh(store: &Store, client_id: &str, presented: &Secret, narrow: Option<Scopes>,
  resource: Option<Audience>, now: UnixMillis) -> std::result::Result<Minted, RefreshError>
    // resource is the request's `resource`; an MCP grant only refreshes under its own audience
pub fn revoke_presented(store: &Store, client_id: &str, token_text: &str, now: UnixMillis) -> Result<()> // unknown => Ok
pub(crate) fn revoke_row(tx: &Transaction<'_>, grant: GrantId, reason: u8, now: UnixMillis) -> Result<bool> // was live
pub fn revoke_grant(tx: &Transaction<'_>, authority: Authority, grant: GrantId, now: UnixMillis) -> Result<()>
    // owner, platform admin, or (service principal's grant) its home tenant's admin; else NotFound; reason 7; audited
pub fn revoke_all_for_user(tx: &Transaction<'_>, user: UserId, reason: u8, now: UnixMillis) -> Result<usize>
pub(crate) fn revoke_for_tenant(tx: &Transaction<'_>, tenant: TenantId, now: UnixMillis) -> Result<usize>
pub(crate) fn revoke_for_membership(tx: &Transaction<'_>, user: UserId, tenant: TenantId, now: UnixMillis) -> Result<usize>
#[derive(Clone, Debug, PartialEq, Eq)] pub struct GrantRecord { pub id: GrantId, pub user: UserId, pub client_id: String,
  pub kind: GrantKind, pub scopes: Scopes, pub tenant: Option<TenantId>, pub repo: Option<RepoId>,
  pub name: Option<String>, pub created: UnixMillis, pub expires: UnixMillis,
  pub last_used: Option<UnixMillis>, pub revoked: bool }
pub(crate) const GRANT_COLUMNS: &str;  pub(crate) fn raw_grant(&Row) -> rusqlite::Result<RawGrant>;
pub(crate) fn grant_record(RawGrant) -> Result<GrantRecord>   // SELECT {GRANT_COLUMNS} FROM oauth_grants … → GrantRecord
pub fn grants(conn: &Connection, authority: Authority, user: UserId, limit: u16) -> Result<Vec<GrantRecord>> // self or platform; 1..=100
pub fn issue_grant_trusted(store: &Store, g: NewGrant<'_>, now: UnixMillis) -> Result<Minted> // tests / host-local; audits OAuthGrantIssued
pub fn purge_expired(store: &Store, now: UnixMillis, limit: u32) -> Result<usize>
// also: sentinel_store::local_auth::username_of(conn, user) -> Result<Option<String>>
// audit: crate::local_auth::audit(tx, Event::…, actor, subject, host_local, detail) — events 48–55
```

The flow modules:

```rust
// oauth/code.rs — see "Authorization code flow" for the extra consent helpers
pub struct ConsentChoice { pub tenant: TenantId, pub slug: String, pub role: Role }
pub fn consent_choices(conn: &Connection, user: UserId) -> Result<Vec<ConsentChoice>>   // at most MAX_CONSENT_CHOICES
pub fn repo_named(conn: &Connection, user: UserId, tenant: TenantId, name: &str) -> Result<RepoId>
pub struct Approval<'a> { pub client_id: &'a str, pub redirect_uri: &'a str, pub code_challenge: &'a str,
  pub authority: Authority, pub scopes: Scopes, pub tenant: Option<TenantId>, pub repo: Option<RepoId>, pub audience: Audience }
pub fn approve(store: &Store, a: &Approval<'_>, now: UnixMillis) -> Result<Secret>
pub fn deny(store: &Store, client_id: &str, user: UserId) -> Result<()>
#[derive(Debug)] pub enum CodeError { Invalid, Replay, Store(Error) }
pub fn exchange(store: &Store, client_id: &str, code: &Secret, redirect_uri: &str, verifier: &str, now: UnixMillis)
  -> std::result::Result<Minted, CodeError>
// oauth/device.rs
#[derive(Debug)] pub struct DeviceStart { pub device: Secret, pub user_code: String, pub expires: UnixMillis, pub interval_ms: i64 }
pub fn begin(store: &Store, client_id: &str, scopes: Scopes, audience: Audience, now: UnixMillis) -> Result<DeviceStart>
pub struct DeviceView { pub client_name: String, pub scopes: Scopes, pub expires: UnixMillis }
pub fn view(conn: &Connection, user_code: &str, now: UnixMillis) -> Result<DeviceView>
#[derive(Clone, Copy, Debug)] pub enum Decision { Approve { scopes: Scopes, tenant: Option<TenantId>, repo: Option<RepoId> }, Deny }
pub fn decide(store: &Store, user_code: &str, authority: Authority, d: Decision, now: UnixMillis) -> Result<()>
#[derive(Debug)] pub enum Poll { Pending, Denied, Expired, Issued(Minted) }
pub fn poll(store: &Store, client_id: &str, device: &Secret, now: UnixMillis) -> Result<Poll>
// oauth/service.rs
pub fn issue_service_grant(tx: &Transaction<'_>, authority: Authority, tenant: TenantId, account: UserId,
  name: &str, scopes: Scopes, repo: Option<RepoId>, lifetime_ms: i64, reason: Option<&str>,
  now: UnixMillis) -> Result<(GrantId, Secret, UnixMillis)>
pub fn service_grants(conn: &Connection, principal: Principal, tenant: TenantId, account: UserId) -> Result<Vec<GrantRecord>>
pub fn allow_repo(tx: &Transaction<'_>, authority: Authority, tenant: TenantId, account: UserId, repo: RepoId,
  permissions: Permissions, reason: Option<&str>) -> Result<()> // NONE withdraws; step-up and reason as for issuing
```

Migration 30 details the flows rely on: `oauth_device_codes.status` moves only 0→1|2 and 1→3, the approver may narrow `scopes` once in the 0→1 update, and `user_id`/`tenant_id`/`repo_id`/`decided_ms` are written once; `oauth_codes.consumed_ms` and `grant_id` are set once; the partial index `oauth_device_pending(expires_ms) WHERE status = 0` serves the pending cap; `oauth_codes_by_grant` and `oauth_device_by_grant` index the grant links.

## Device authorization

RFC 8628, for a CLI on a machine without a browser (`sentinel auth login --device`). The device code goes only to the polling client; a person approves on `/device` in a browser where they are signed in.

**Request.** `POST /oauth/device_authorization` with `client_id` (the client must be device-capable, else `unauthorized_client`), optional `scope` (default `Scopes::CLI_DEFAULT` ∩ the client's ceiling; unknown or beyond the ceiling is `invalid_scope`) and optional `resource` (`invalid_target` unless `{issuer}/api/v1`). It is admitted by the per-client device bucket and the begin budget (**Admission** above). The answer is `DeviceAuthorization`: `device_code` (`sntl_dc_…`), `user_code` `XXXX-XXXX`, `verification_uri` `{issuer}/device`, `verification_uri_complete` `{issuer}/device?user_code=XXXXXXXX`, `expires_in: 600`, `interval: 5`. The deployment holds at most `MAX_PENDING_DEVICE` (1024) unexpired pending requests; beyond it the answer is `429 slow_down` with `retry-after: 5`. The count walks the partial index of pending rows and stops at the cap; expired requests stop counting without a purge.

**Polling.** `POST /oauth/token` with `grant_type=urn:ietf:params:oauth:grant-type:device_code`, `client_id` and `device_code`. Each poll is one primary-key read; only the poll that finds an approved request writes. Answers (400 unless issued):

| Answer | When |
|---|---|
| `authorization_pending` | nobody has decided yet |
| `slow_down` | this device polled sooner than its current interval; the interval grows by 5 s (`SLOW_DOWN_STEP_MS`) each time, up to the request's life |
| `access_denied` | denied on the page, or approved by an account that can no longer hold a grant |
| `expired_token` | undecided or unredeemed after 10 minutes |
| `200` token response | approved: the grant (kind device, the approved terms, 90 days), its first pair and the redemption are one writer transaction |
| `invalid_grant` | unknown, malformed or another client's device code, or one already redeemed — so a request yields tokens exactly once. A second redemption does **not** revoke the grant the first one produced (unlike a replayed authorization code): the device code only ever travelled between the server and the polling client, and a client that lost the first answer simply signs in again |

The pacing is in memory (`OAuthState::device_polls`, digest → last poll and interval). Only requests the store confirmed as pending are remembered, so unknown codes cannot grow it; it holds at most `MAX_PENDING_DEVICE` entries, dropping ones idle for a whole request life when full. A final answer forgets the entry; a controller restart forgets them all, which only resets intervals to 5 s.

**Approval page.** `GET /device` without a session shows the embedded password sign-in (a bearer credential or access token is not a session). With one, it asks for the user code (typed case-insensitively, dash and spaces ignored), then shows the client's name, the issuer, the signed-in username, the code for comparison, the time left and one checkbox per requested scope (`tenant:admin` and `platform:admin` flagged), plus optional tenant slug and repository name fields. These are plain text fields, not a selector like the consent page's (the page never lists the approver's tenants or repositories); what is typed is resolved server-side only among the approver's live memberships (`auth::narrowing_by_name`: an active tenant it belongs to, and a repository of it the approver can see — every one for a tenant admin, the granted ones otherwise). Every approval the account cannot make — a tenant or repository that does not exist, one in a tenant it has no part in, one it cannot see, a scope beyond it — gets the same `403` page, byte for byte, spends nothing, and counts as a wrong code toward the lockout below, so the form cannot be used to learn which tenants or repositories exist elsewhere. `POST /device` carries `user_code`, `action=approve|deny`, the ticked `scope_{name}` fields, `tenant`, `repo` and a `form_token` keyed to the session's CSRF digest (`cookie::form_token`); a missing or foreign token is `403`, and so is an `Origin` header other than the issuer's. Approval may only narrow: at least one requested scope, `platform:admin` only for a super admin, the tenant an active membership of the approver, the repository one of that tenant. Only an active person decides — pending, rejected and suspended accounts and service principals are refused — and the grant's insert trigger re-checks the approver at redemption, so an account suspended between approval and polling redeems nothing (`access_denied`) and the request is spent. Decisions are audited (`OAuthDeviceApproved` 53, `OAuthDeviceDenied` 54, then `OAuthGrantIssued` with detail `device`).

**Guessing.** A user code is 8 symbols of 20 (about 34.6 bits) and lives 10 minutes. Every wrong or malformed code an account enters on the page, by `GET` or `POST`, counts, and so does every refused approval; after five within ten minutes (`OAuthState::user_code_failures`) the page answers `429` for that account until the window ends, even for a correct code. The map is hard-bounded at 4096 accounts: when it is full of live windows (and one sweep a second finds none ended), an account it has no room for is refused with the same `429` rather than left uncounted — evicting a live count would hand its owner fresh guesses. No page — entry, approval, result, error or sign-in — ever contains the device code.

Store API (`sentinel_store::oauth::device`): `begin` (`NotFound` unknown client, `Forbidden` not device-capable, `InvalidInput("scope")`, `QuotaExceeded` at the cap), `view` (pending and unexpired only), `decide` (`NotFound` for no pending request with that code, `Forbidden`/`InvalidInput` per the rules above; nothing is spent by a refused decision), `poll` (`Pending`, `Denied`, `Expired`, `Issued(Minted)`; `NotFound` as `invalid_grant`). A query-plan test keeps the cap count, the user-code lookup and the poll on indexes.

## HTTP plumbing (`sentinel-api`, crate-private)

`routes::route` first calls `oauth::route(state, request, method, &parts, query) -> Option<Route>`, which owns `/.well-known/*`, `/oauth/*`, `/device`, `/api/v1/grants*` and `/api/v1/tenants/{slug}/service-accounts*`. `routes::Reply` is `pub(crate)` with `Json(u16, Value, Vec<Header>)`, `Stream(…)` and `Html(u16, String, Vec<Header>)`; every `Html` reply is sent with `content-type: text/html; charset=utf-8` and `html::SECURITY_HEADERS` (`content-security-policy: default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'` — deliberately no `form-action` — `x-frame-options: DENY`, `referrer-policy: no-referrer`, `cache-control: no-store`). `pub(crate) type Route = Result<Reply, ApiError>`.

Helpers for the flows:

```rust
// routes.rs (pub(crate)): header(name, value) -> Header; ok(Value) -> Route; err(ErrorCode, msg) -> ApiError;
//   store_error(StoreError) -> ApiError; header_value(&Request, &'static str) -> Option<&str>;
//   body(&mut Request) / body_limit(&mut Request, usize) -> Result<Vec<u8>, ApiError>; parse::<T>(&[u8]);
//   query_param(query, name) (NOT percent-decoded; use form_urlencoded::parse for OAuth queries);
//   identify(state, &Request, mutation) -> Result<Identity, ApiError>; id::<T>(text, what)
// auth.rs: Identity { principal, user, super_admin, via: Via::{Bearer, Session, OAuth}, csrf, scopes: Scopes,
//   grant: Option<GrantId>, expires: Option<UnixMillis> }; require_scope(&Identity, Scopes) -> Result<(), ApiError>
// oauth/mod.rs:
pub(crate) struct OAuthState { pub issuer: String, pub origin: String /* scheme://host[:port] of the issuer */,
  pub path: String /* the issuer's path or "" */, pub api_resource: String /* {issuer}/api/v1 */,
  pub resource_metadata: String /* RFC 9728 location */, pub login_url: String, pub device_url: String,
  pub form_key: [u8; 32], pub token_budget: Mutex<Limiter>, pub begin_budget: Mutex<Limiter>,
  pub device_budget: Mutex<Limiter>, pub device_polls: Mutex<HashMap<[u8; 32], (Instant, u32)>>,
  pub user_code_failures: Mutex<WrongCodes> }   // State.oauth; State.subscribers: AtomicUsize
// OAuthState::local_path(&str) -> &str strips a forwarded issuer path; routes::handle calls it first
pub(crate) struct Form;  Form::parse(&[u8]) -> Result<Form, OAuthError>;  form.get(name) -> Option<&str>
pub(crate) fn read_form(&mut Request) -> Result<Form, Reply>     // content type, 8 KiB bound, duplicates
pub(crate) fn error(OAuthErrorCode, &str) -> Reply;  error_status(u16, OAuthErrorCode, &str) -> Reply
pub(crate) fn store_failure(sentinel_store::Error) -> Reply      // busy -> temporarily_unavailable, else server_error
pub(crate) fn token_reply(&Minted, now: UnixMillis) -> Reply     // TokenResponse + no-cache headers
pub(crate) fn admit(state, &Request, Budget) -> Result<(), Reply> // per-client bucket, then the ceiling
pub(crate) fn session(state, &Request) -> Option<Identity>       // a session cookie identity, never a bearer
// oauth/html.rs: SECURITY_HEADERS; escape_into(&mut String, &str);
//   document(title, body) -> String; page(status, title, body) -> Reply; error_page(status, message) -> Reply;
//   redirect(location) -> Reply /* 303, empty body */; sign_in_page(login_url, title, message) -> Reply
// the flow entry points the router calls:
// code.rs:    pub(crate) fn authorize(state: &State, request: &mut Request, method: &str, query: &str) -> Route
//             pub(crate) fn token(state: &State, client: &Client, form: &Form) -> Reply
// device.rs:  pub(crate) fn authorization(state: &State, request: &mut Request) -> Route
//             pub(crate) fn page(state: &State, request: &mut Request, method: &str, query: &str) -> Route
//             pub(crate) fn token(state: &State, client: &Client, form: &Form) -> Reply
// service.rs: pub(crate) fn grants(state: &State, request: &mut Request, method: &str, rest: &[&str]) -> Route
//             pub(crate) fn accounts(state: &State, request: &mut Request, method: &str, slug: &str,
//                                    rest: &[&str], query: &str) -> Route
```

The token endpoint has already checked `grant_type`, `client_id` (unknown is `invalid_client`), `resource` and the rate limit before `code::token`/`device::token` run; those check the client's own capability (`unauthorized_client`). `sentinel_auth::cookie::{form_key, form_token, form_token_accepted}` key consent and device forms to the session's CSRF digest.

## Service-account grants

A service account is a service principal (`users.kind = 1`) confined to its home tenant; it never signs in. An administrator of that tenant (a platform administrator also qualifies) gives it repository access and issues it **service grants**: named refresh-token grants of kind 3 for the `sentinel-cli` client, narrowed to the home tenant and optionally one of its repositories. The agent imports the refresh token (`sentinel auth login --grant-file`, [CLI](cli.md)) and from then on refreshes like any login.

Routes (JSON, `sentinel.error/1`; every one needs the `tenant:admin` scope and, in the store, live administration of the tenant — members get `403`; a tenant the caller has no part in is `404` exactly like one that does not exist, as are unknown accounts and repositories):

| Route | Body | Answer |
|---|---|---|
| `POST /api/v1/tenants/{slug}/service-accounts` | `{name, role?: "reader"\|"operator", reason?}` (default operator) | `201 {user, name, role}` |
| `PUT /api/v1/tenants/{slug}/service-accounts/{usr}/repos/{name}` | `{access: ["read", "run"], reason?}` (`[]` withdraws) | `200 {user, repo, access}` |
| `POST /api/v1/tenants/{slug}/service-accounts/{usr}/grants` | `{name, scope, repo?, expires_in_ms?, reason?}` | `201 {grant, refresh_token, expires_ms, scope}` |
| `GET /api/v1/tenants/{slug}/service-accounts/{usr}/grants` | | `200 {grants: [...]}` |

The three mutating routes need a **browser session that stepped up** within the policy window, re-checked in the writing transaction ([step-up](step-up.md#issuing-credentials)): a refresh token outlives the session that asked for it, so a stolen bearer or OAuth token — even one holding `tenant:admin` — answers `forbidden` with `details.step_up`. A platform administrator who does not administer the tenant also gives a `reason` (audited as `platform-override`). Grants a person minted are revoked when that person's sessions are revoked, whatever the cause ([step-up](step-up.md#service-credentials-minted-by-a-session)). `GET /grants` and `DELETE /grants/{grt}` need `tenant:admin` (or a browser session) except for the token's own grant ([API](api.md)).

Issuance rules: `scope` is space-separated scope names, non-empty, never `tenant:admin` or `platform:admin` (`400`; the insert trigger refuses them too); the lifetime defaults to 30 days (`SERVICE_DEFAULT_MS`) within 1 hour..90 days (`SERVICE_MIN_MS`..`SERVICE_MAX_MS`, else `400`); `repo` must be a repository of the tenant; the account must be an active service principal of the tenant. One writer transaction writes the grant (`created_by` = the administrator and, for a live browser authority, `created_session` = its session, audited `ServiceGrantIssued` 55) and a single refresh token of generation 1 whose idle expiry is the grant's own — no access token is minted, since the holder refreshes first. The refresh token appears exactly once, in the `201`; only its digest is stored, and nothing lists or re-reveals it. A service grant's repository access remains the live `repo_grants` check: the grant is a ceiling, `PUT …/repos/{name}` is the authority.

Listing is metadata only, newest first, at most 100: `{id, user, client_id, kind: "service", scope, tenant, repo, name, created_ms, expires_ms, last_used_ms, revoked}`. A revoked grant is listed (with `revoked: true`) only until the next maintenance tick purges it — at most about ten minutes; the audit trail, not the listing, is the lasting record of a revocation.

Grants of any kind:

| Route | Who | Answer |
|---|---|---|
| `GET /api/v1/grants` | any authenticated caller | `200 {grants: [...]}`: the caller's own grants, same metadata shape |
| `DELETE /api/v1/grants/{grt}` | the grant's owner, an administrator of a service grant's home tenant, or a platform administrator | `200 {grant, revoked: true}` (reason 7, audited); anyone else `404`; revoking a revoked grant is `200` |

After revocation the grant's access tokens are `401` and its refresh tokens `invalid_grant`. Tenant suspension revokes every service grant of the tenant (reason 6).

Store API (`sentinel_store::oauth::service`): `issue_service_grant(tx, authority, tenant, account, name, scopes, repo, lifetime_ms, reason, now) -> (GrantId, Secret, UnixMillis)` (`Forbidden` not an administrator; `NotFound` account or repository; `InvalidInput` scope, lifetime or name), `service_grants(conn, principal, tenant, account)` (`Forbidden`, `NotFound`), and `allow_repo(tx, authority, tenant, account, repo, permissions, reason)`, which confines `auth::set_repo_grant` to a service principal and repository of that tenant. Both writes re-check the authority in the transaction they make (`Authority::require_tenant_access_change`), which is what enforces the step-up; `reason` is the platform override the audit records. Revocation is `oauth::revoke_grant`.

The CLI is `sentinel service-account create|allow|grant|grants|revoke` ([CLI](cli.md#service-accounts)).

Tests: `crates/sentinel-store/tests/oauth_device.rs` and `oauth_service.rs` (store rules), `crates/sentinel-api/tests/oauth_device.rs` and `oauth_service.rs` (HTTP, including the end-to-end create → allow → grant → refresh → read runs → revoke → `invalid_grant`), `crates/sentinel/tests/service_accounts.rs` (the CLI binary against an in-process controller), and unit tests for the poll pacing and the CLI's argument checks.

## Tests and harness

`crates/sentinel-store/tests/oauth_tokens.rs` (store), `crates/sentinel-store/tests/oauth_scope_bits.rs` (the `artifacts:write` bit crossing a client cap, a code, its grant, the refresh chain and a device authorization), `crates/sentinel-api/tests/oauth_core.rs` (HTTP) and the unit tests in `sentinel-core::auth`, `sentinel-auth::oauth`/`cookie`, `sentinel-protocol::oauth` and `sentinel-store::oauth` (query plans). `oauth_core.rs` holds the harness the other OAuth suites copy: `deployment()` (a bootstrapped super admin `root` with password `PASSWORD` administering tenant `acme` with repository `app`, an operator `dev` with read and run on it, an `sntl_` credential for root, a real server on `127.0.0.1:0` whose issuer is its base URL), `send(d, method, path, Body::{None, Json, Form}, headers) -> Reply { status, headers, body }` (redirects are returned, not followed), `get`, `grant(d, user, scopes) -> Minted` (`issue_grant_trusted`) and `bearer(&access)`.

## End-to-end verification and known limits

`crates/sentinel/tests/oauth_e2e.rs` drives the real CLI binary through every flow above against an in-process controller: browser login (consent with a password session, the `303` followed to the CLI's loopback listener), device login, the refusals, concurrent refresh, lost-response recovery and replay, cascading revocation, server/profile confusion, logout, service-grant import and `sentinel doctor`, scanning every output for token material ([CLI](cli.md#verification) lists each case). On Linux, `crates/sentinel/tests/cli.rs` adds a device login against a real `sentinel server` process.

Known limits:

- **GitHub-only accounts sign in through GitHub.** With GitHub sign-in configured, the consent and device pages offer "Sign in with GitHub" beside the password form; the browser returns to the same page with its parameters intact, and the consent form token is minted from the new session ([GitHub sign-in](github-sign-in.md#browser-routes)). A consent page shows such an account as "you", since it has no username. `oauth_e2e.rs::a_github_only_account_signs_the_cli_in_through_github` drives the whole CLI login this way.
- **One profile, one machine.** Two machines sharing one profile's credential present the same refresh token twice, which is replay and revokes the grant; the lock only serializes processes that share one configuration directory. Separate configuration directories on one machine hold separate credentials (the OS-store key names the directory; [CLI](cli.md)).
- **Narrowing granularity.** A grant narrows to at most one tenant and one repository (the `Principal` shape).
- **Open consent pages end with the process.** The form key is per process, so a controller restart invalidates consent and device pages that are already open; reloading them works.
- **Credential stores.** Linux has no Secret Service backend by decision (the owner-only file store is used; the reasoning is in [the CLI's credential storage](cli.md#credential-storage)). Windows uses Credential Manager. macOS is not supported.
