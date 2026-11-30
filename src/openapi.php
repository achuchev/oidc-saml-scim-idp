<?php
declare(strict_types=1);

/**
 * OpenAPI 3.1.0 Specification Generator & Interactive Swagger UI 5 Documentation Portal.
 */

/**
 * Builds the OpenAPI document for $baseUrl. build_openapi_spec("/") gives the host-independent
 * copy committed as openapi.json in the repository root (encoded with JSON_PRETTY_PRINT |
 * JSON_UNESCAPED_SLASHES plus a final newline): its server URL is "/" and its OAuth2 token URL
 * is relative, so a copy served from any deployment never names another deployment's host
 * (G1e-04). Served specs use the configured public base URL.
 */
function build_openapi_spec(string $baseUrl): array
{
    $serverUrl = $baseUrl === "/" ? "" : (rtrim($baseUrl, "/") ?: "http://localhost:8080");
    $serverEntryUrl = $serverUrl === "" ? "/" : $serverUrl;
    // The console session cookie bootstrap sets: __Host- prefixed whenever the site uses https.
    $sessionCookie = str_starts_with($serverUrl, "http://") ? "IDPSESSID" : "__Host-IDPSESSID";
    // Why the IP allowlist refuses a request: IP_ALLOWLIST_REASONS in src/ip_allowlist.php, written
    // out here because openapi.json is generated from this file alone. Keep the two lists equal.
    $ipAllowlistReasons = [
        "not_listed", "bad_forwarded_for", "unknown_address", "config_error", "check_failed",
        "console_not_listed", "console_config_error",
    ];
    $ipAllowlistReasonText = "`not_listed`: the address is outside every range; `bad_forwarded_for`: a trusted proxy sent a malformed X-Forwarded-For header (or more than 32 hops or 4096 bytes); `unknown_address`: the connection's address (REMOTE_ADDR) is not an IP address; `config_error`: no entry is usable, or config.php sets `ip_allowlist` but does not load; `check_failed`: the check itself failed; `console_not_listed`: a console request (the console page, sign-in or a console-session call) from an address outside `console_ip_allowlist`, or whose address cannot be determined; `console_config_error`: `console_ip_allowlist` has no usable entry, or config.php sets it but does not load";
    // One usable entry of ip_allowlist or console_ip_allowlist in the status document.
    $ipAllowlistRangeItem = [
        "type" => "object",
        "properties" => [
            "label" => ["type" => "string", "example" => "Office", "description" => "Name given in config.php; empty when none"],
            "entry" => ["type" => "string", "example" => "203.0.113.0/24", "description" => "The entry as written"],
            "cidr" => ["type" => "string", "example" => "203.0.113.0/24", "description" => "The block it matches, in canonical form"],
            "family" => ["type" => "integer", "enum" => [4, 6]],
            "prefix" => ["type" => "integer", "example" => 24],
            "notes" => ["type" => "array", "items" => ["type" => "string"], "description" => "For example that host bits were set, or that the block matches every address"],
        ],
    ];

    return [
        "openapi" => "3.1.0",
        "info" => [
            "title" => "Identity Cloud Management & Federation API",
            "version" => "2.1.0",
            "summary" => "Programmatic Administration API for Multi-Tenant OIDC 1.0, SAML 2.0 & macOS Touch ID Identity Providers",
            "description" =>
                "REST API for programmatically provisioning and configuring Identity Providers, SAML 2.0 Service Providers (including inline SP Metadata XML import), OpenID Connect 1.0 Relying Parties, JWKS/X.509 signing keys, Shared Directory Users, and Workload JWTs.\n\n" .
                "### Authentication for External API Clients\n" .
                "Create a scoped **Admin API Client** in the Console (**API Clients & OpenAPI**) to obtain a `client_id` (`iac_...`) and `api_token` / `client_secret` (`idp_adm_...`). External clients can authenticate using any of:\n" .
                "1. **Bearer Token**: `Authorization: Bearer idp_adm_...` *(or `Authorization: ApiKey idp_adm_...`)*\n" .
                "2. **API Key Header**: `X-API-Key: idp_adm_...`\n" .
                "3. **HTTP Basic Auth**: `Authorization: Basic base64(client_id:client_secret)`\n" .
                "4. **OAuth 2.0 Client Credentials**: Exchange `client_id` + `client_secret` at `POST /api/oauth2/token` (`grant_type=client_credentials`) for a short-lived `idp_at_...` Bearer token.\n\n" .
                "An Admin API Client (and its access tokens) stops working as soon as its owner is removed from the administrator list (`users.txt`). A client with `allowed_ips` authenticates only from those addresses: from any other address its credentials get the same `401` as invalid ones, and the attempt is recorded in the owner's administrator audit log (`admin_client.source_denied`). The former per-administrator legacy API key (`Authorization: ApiKey <key>` at `POST /api/token`) is retired: it is no longer returned by the console and is accepted only while the operator sets `OIDC_LEGACY_ADMIN_API_KEY=1` (`legacy_admin_api_key` in config.php).\n\n" .
                "Credentials are verified before any rate limit applies, and only failures are counted, per client address: after 12 failed credential checks within 5 minutes (10 at `POST /api/oauth2/token`), further failures from that address get `429` for 5 minutes. A valid credential is never refused by this limit. A request with a console session and an `Authorization` header that is not an Admin API client credential (for example the Basic credentials of an authentication gate in front of the console) is authenticated by its session.\n\n" .
                "### Console Sessions and SCIM Credentials\n" .
                "The Admin Console authenticates with its session cookie (`ConsoleSession`); state-changing requests made with the cookie also need the `X-CSRF-Token` header (`ConsoleCsrfToken`, the `csrfToken` value from `/api/me`). Managing Admin API Clients and the IP allowlist status and blocked-request log accept **only** a console session: API clients get `403`. The administrator audit log (`GET /api/admin-audit-logs`) accepts a console session or an Admin API client that an administrator granted `can_read_admin_audit`. The hosted SCIM 2.0 server (`/{idpId}/scim/v2`) accepts a SCIM token (`idp_scim_...`) or an Admin API Client token (`idp_adm_...` / `idp_at_...`) that can access the provider and has `user_scope` `read` (`write` for changes), sent as `Authorization: Bearer` or `X-API-Key`; HTTP Basic and `Authorization: ApiKey` are not accepted there.\n\n" .
                "### Provider-Level Scoping\n" .
                "Each Admin API Client can be restricted to **one or more specific providers** (`provider_scope: \"selected\"`, `allowed_provider_ids: [...]`) or granted access to **all providers** (`provider_scope: \"all\"`), with independent read/write controls and optional `can_create_providers` auto-granting.\n\n" .
                "### Directory Access and Capabilities\n" .
                "`user_scope` governs everything that reads or changes the shared directory: `/api/users`, `/api/groups`, passkey deletion, and SCIM tokens and connectors (listing needs `read`; creating, changing, deleting, testing or syncing needs `write`). A SCIM token can never carry more access than its creator's `user_scope`. Password-pushing SCIM connectors can only be created or changed from the console (unless the operator sets `OIDC_ALLOW_API_CLIENT_PASSWORD_PUSH=1`). Minting JWTs at `POST /api/token`, importing private signing keys (`keyMode: \"paste\"`), and creating, changing or rotating the secret of an OIDC client that can use the `client_credentials` grant (its tokens carry its `client_id` as their subject) require the `can_mint_tokens` capability, which an administrator grants per client. Clients created before the capability existed do not have it (the operator can restore the old rule, under which provider `write` permission was enough, with `OIDC_LEGACY_API_CLIENT_TOKEN_MINTING=1`).\n\n" .
                "### Durations\n" .
                "Duration fields (`keyTtl`, `ttl`, `retention`, `leadTime`, `expires_in`, ...) take a number of seconds (`3600`) or a duration such as `90min`, `1h`, `2h30m`, `1 day` or `1w`. Values that cannot be parsed are rejected with `400`; nothing is silently replaced or clamped.",
        ],
        "servers" => [
            [
                "url" => $serverEntryUrl,
                "description" => "Active Identity Provider Server",
            ],
        ],
        "tags" => [
            [
                "name" => "Authentication & Introspection",
                "description" => "OAuth 2.0 Client Credentials token exchange, caller scope introspection, and admin console sessions.",
            ],
            [
                "name" => "Admin API Clients",
                "description" => "Create and manage provider-scoped programmatic API clients (requires interactive Admin Console session).",
            ],
            [
                "name" => "Identity Providers",
                "description" => "Create, inspect, configure, and delete OIDC 1.0 + SAML 2.0 Identity Provider tenants.",
            ],
            [
                "name" => "SAML 2.0 Applications & Metadata",
                "description" => "Manage SAML 2.0 Service Providers, import SP Metadata XML, inspect IdP Metadata, and rotate SAML X.509 certificates.",
            ],
            [
                "name" => "OIDC 1.0 Clients",
                "description" => "Create, update, rotate secrets for, and delete OpenID Connect 1.0 Relying Party applications.",
            ],
            [
                "name" => "Signing Keys (JWKS)",
                "description" => "Manage OIDC/JWT signing keys (`RS256`–`RS512`, `ES256`–`ES512`, `EdDSA`), active key selection, and key pruning.",
            ],
            [
                "name" => "Directory Users & Touch ID",
                "description" => "Manage Shared Directory test users, custom role attributes, and macOS Touch ID (WebAuthn) enrollment links.",
            ],
            [
                "name" => "Audit Logs & Workload JWTs",
                "description" => "Query per-provider SSO audit events and mint headless machine/Kubernetes JWTs.",
            ],
            [
                "name" => "IP Allowlist",
                "description" => "The operator's IP allowlist (set in config.php or the environment; read-only here) and the requests it refused. Console session only, and only the administrators in ip_allowlist_admins when the operator sets it. Clients outside the allowlist get an empty 404 from every URL.",
            ],
            [
                "name" => "SCIM 2.0 Provisioning",
                "description" => "Hosted Inbound SCIM 2.0 Server (`/{idpId}/scim/v2`), SCIM Bearer tokens, and Outbound SCIM 2.0 Push Connectors (including optional password sync).",
            ],
            [
                "name" => "Public IdP Protocol Endpoints",
                "description" => "Public SAML 2.0 Metadata/SSO/SLO and OIDC 1.0 Discovery/JWKS/Authorize/Token/UserInfo endpoints.",
            ],
        ],
        "security" => [
            ["BearerToken" => []],
            ["ApiKeyHeader" => []],
            ["BasicClientCredentials" => []],
            ["OAuth2ClientCredentials" => []],
            ["ConsoleSession" => [], "ConsoleCsrfToken" => []],
        ],
        "paths" => [
            "/api/oauth2/token" => [
                "post" => [
                    "tags" => ["Authentication & Introspection"],
                    "summary" => "Issue OAuth 2.0 Client Credentials Access Token",
                    "description" => "Exchanges an Admin API Client `client_id` and `client_secret` for a short-lived `Bearer` token (`idp_at_...`). Credentials may be supplied via HTTP Basic auth or request body. The credentials are verified first and only failures are counted: after 10 failures within 5 minutes from one client address, further failures from it get `429` for 5 minutes. Valid credentials are never refused.",
                    // {} (credentials in the body) must encode as an empty object, not [].
                    "security" => [["BasicClientCredentials" => []], new stdClass()],
                    "requestBody" => [
                        "required" => false,
                        "content" => [
                            "application/x-www-form-urlencoded" => [
                                "schema" => [
                                    "type" => "object",
                                    "properties" => [
                                        "grant_type" => ["type" => "string", "enum" => ["client_credentials"], "default" => "client_credentials"],
                                        "client_id" => ["type" => "string", "example" => "iac_9f8e7d6c5b4a3210"],
                                        "client_secret" => ["type" => "string", "example" => "idp_adm_4f9a2c8e1b0d7e3a_..."],
                                        "ttl" => ["type" => ["integer", "string"], "default" => 3600, "description" => "Token lifetime from 60 to 86400 seconds, as seconds or a duration such as `90min` or `2h`; anything else is rejected with `400 invalid_request`."],
                                    ],
                                ],
                            ],
                            "application/json" => [
                                "schema" => [
                                    "type" => "object",
                                    "properties" => [
                                        "grant_type" => ["type" => "string", "enum" => ["client_credentials"], "default" => "client_credentials"],
                                        "client_id" => ["type" => "string"],
                                        "client_secret" => ["type" => "string"],
                                        "ttl" => ["type" => ["integer", "string"], "default" => 3600, "description" => "60 to 86400 seconds, as seconds or a duration such as `90min`."],
                                    ],
                                ],
                            ],
                        ],
                    ],
                    "responses" => [
                        "200" => [
                            "description" => "Short-lived Bearer access token issued",
                            "content" => [
                                "application/json" => [
                                    "schema" => [
                                        "type" => "object",
                                        "properties" => [
                                            "access_token" => ["type" => "string", "example" => "idp_at_..."],
                                            "token_type" => ["type" => "string", "example" => "Bearer"],
                                            "expires_in" => ["type" => "integer", "example" => 3600],
                                            "provider_scope" => ["type" => "string", "enum" => ["selected", "all"]],
                                            "allowed_provider_ids" => ["type" => "array", "items" => ["type" => "string"]],
                                            "provider_permission" => ["type" => "string", "enum" => ["read", "write"]],
                                            "user_scope" => ["type" => "string", "enum" => ["none", "read", "write"]],
                                        ],
                                    ],
                                ],
                            ],
                        ],
                        "400" => ["description" => "`invalid_request` (for example an invalid `ttl`) or `unsupported_grant_type`"],
                        "401" => ['$ref' => "#/components/responses/Unauthorized"],
                        "429" => ["description" => "Too many failed authentication attempts from this address; retry after the `Retry-After` delay. Valid credentials are still accepted."],
                    ],
                ],
            ],
            "/api/login" => [
                "post" => [
                    "tags" => ["Authentication & Introspection"],
                    "summary" => "Sign In to the Admin Console",
                    "description" => "Starts a console session for an administrator listed in `users.txt` and returns its CSRF token. `users.txt` entries must be password hashes (`password_hash()`, for example bcrypt or argon2id); plaintext entries are accepted only while the operator sets `OIDC_ALLOW_PLAINTEXT_ADMIN_PASSWORDS=1`, and only with at least 12 characters.\n\n" .
                        "**Second factor.** An administrator with an authenticator app (see `/api/admin-mfa`), or every administrator while the operator sets `OIDC_ADMIN_REQUIRE_MFA=1`, must also send the app's current 6-digit code as `otp`. Without it, a correct password answers `401` with `mfa_required: true` and starts no session. An administrator who must use an app but has none gets `mfa_enrollment_required: true` and a new `totp` secret; signing in again with a code from it confirms the app and signs in. Each code works once.\n\n" .
                        "**Rate limits.** A successful sign-in sets a signed, HttpOnly known-device cookie (`__Host-IDPADMDEV` over https, `IDPADMDEV` over http) for 30 days. From a browser with that cookie, only the failures made with it count (8 per 15 minutes). Other attempts are limited per address and username (8 per 5 minutes), per account from all addresses (10 per 15 minutes), per address across all usernames (20 failures per 15 minutes) and globally (200 failures per 15 minutes, which also raises an alert in the error log and in every administrator's audit log). While a limit applies, even a correct password answers `429`; failures made elsewhere never lock an administrator out of a browser they signed in with before.",
                    "security" => [],
                    "requestBody" => [
                        "required" => true,
                        "content" => [
                            "application/json" => [
                                "schema" => [
                                    "type" => "object",
                                    "required" => ["username", "password"],
                                    "properties" => [
                                        "username" => ["type" => "string"],
                                        "password" => ["type" => "string", "writeOnly" => true],
                                        "otp" => ["type" => "string", "example" => "123456", "description" => "Current code of the administrator's authenticator app, when one is required"],
                                    ],
                                ],
                            ],
                        ],
                    ],
                    "responses" => [
                        "200" => [
                            "description" => "Signed in; the session cookie and the known-device cookie are set",
                            "content" => [
                                "application/json" => [
                                    "schema" => [
                                        "type" => "object",
                                        "properties" => [
                                            "user" => ["type" => "string"],
                                            "csrfToken" => ["type" => "string"],
                                            "apiKey" => ["type" => "string", "description" => "Only while the operator sets `OIDC_LEGACY_ADMIN_API_KEY=1`"],
                                        ],
                                    ],
                                ],
                            ],
                        ],
                        "401" => [
                            "description" => "Invalid credentials, or the password was correct and a code from an authenticator app is needed (`mfa_required`)",
                            "content" => [
                                "application/json" => [
                                    "schema" => [
                                        "type" => "object",
                                        "properties" => [
                                            "error" => ["type" => "string"],
                                            "mfa_required" => ["type" => "boolean"],
                                            "mfa_methods" => ["type" => "array", "items" => ["type" => "string", "enum" => ["totp"]]],
                                            "mfa_enrollment_required" => ["type" => "boolean"],
                                            "totp" => ['$ref' => "#/components/schemas/AdminTotpSetup"],
                                        ],
                                    ],
                                ],
                            ],
                        ],
                        "403" => ["description" => "Cross-origin request"],
                        "429" => ["description" => "Too many failed sign-in attempts or invalid codes; retry later, or from a browser that signed in before"],
                    ],
                ],
            ],
            "/api/sessions/revoke" => [
                "post" => [
                    "tags" => ["Authentication & Introspection"],
                    "summary" => "Sign Out the Administrator's Other Console Sessions",
                    "description" => "Console session only. Every other console session of the signed-in administrator (in other browsers or on other devices) ends at its next request; the session that sends this request stays signed in. Admin API Clients are not affected. Audited as `admin.sessions_revoked`.",
                    "security" => [["ConsoleSession" => [], "ConsoleCsrfToken" => []]],
                    "responses" => [
                        "200" => [
                            "description" => "The other sessions are signed out",
                            "content" => [
                                "application/json" => [
                                    "schema" => ["type" => "object", "properties" => ["ok" => ["type" => "boolean", "example" => true]]],
                                ],
                            ],
                        ],
                        "401" => ['$ref' => "#/components/responses/Unauthorized"],
                        "403" => ['$ref' => "#/components/responses/ConsoleSessionRequired"],
                        "500" => ["description" => "The other sessions could not be signed out"],
                    ],
                ],
            ],
            "/api/admin-mfa" => [
                "get" => [
                    "tags" => ["Authentication & Introspection"],
                    "summary" => "Get the Administrator's Second-Factor Status",
                    "description" => "Console session only. Whether the signed-in administrator has an authenticator app, and whether the operator requires one (`OIDC_ADMIN_REQUIRE_MFA=1`).",
                    "security" => [["ConsoleSession" => []]],
                    "responses" => [
                        "200" => [
                            "description" => "Second-factor status",
                            "content" => [
                                "application/json" => [
                                    "schema" => [
                                        "type" => "object",
                                        "properties" => [
                                            "totp" => ['$ref' => "#/components/schemas/AdminTotpStatus"],
                                            "required" => ["type" => "boolean"],
                                        ],
                                    ],
                                ],
                            ],
                        ],
                        "403" => ['$ref' => "#/components/responses/ConsoleSessionRequired"],
                    ],
                ],
            ],
            "/api/admin-mfa/totp" => [
                "post" => [
                    "tags" => ["Authentication & Introspection"],
                    "summary" => "Start Setting Up an Authenticator App",
                    "description" => "Console session only; needs the current `password`. Returns a new TOTP secret (RFC 6238 with SHA-1, 6 digits and 30-second steps) and its `otpauth://` URI. Confirm it within 15 minutes at `POST /api/admin-mfa/totp/confirm`; from then on every console sign-in needs a code. `409` when an app is already set up. An operator resets a lost app by deleting the administrator's row from the `admin_mfa_totp` table.",
                    "security" => [["ConsoleSession" => [], "ConsoleCsrfToken" => []]],
                    "requestBody" => [
                        "required" => true,
                        "content" => [
                            "application/json" => [
                                "schema" => [
                                    "type" => "object",
                                    "required" => ["password"],
                                    "properties" => [
                                        "password" => ["type" => "string", "writeOnly" => true],
                                    ],
                                ],
                            ],
                        ],
                    ],
                    "responses" => [
                        "200" => [
                            "description" => "Pending authenticator app",
                            "content" => ["application/json" => ["schema" => ["type" => "object", "properties" => ["totp" => ['$ref' => "#/components/schemas/AdminTotpSetup"]]]]],
                        ],
                        "403" => ["description" => "Wrong password, or not a console session"],
                        "409" => ["description" => "An authenticator app is already set up"],
                        "429" => ["description" => "Too many wrong passwords"],
                    ],
                ],
                "delete" => [
                    "tags" => ["Authentication & Introspection"],
                    "summary" => "Remove the Authenticator App",
                    "description" => "Console session only; needs the current `password` and, for a confirmed app, a current `otp`. While the operator sets `OIDC_ADMIN_REQUIRE_MFA=1`, the next sign-in sets up a new app.",
                    "security" => [["ConsoleSession" => [], "ConsoleCsrfToken" => []]],
                    "requestBody" => [
                        "required" => true,
                        "content" => [
                            "application/json" => [
                                "schema" => [
                                    "type" => "object",
                                    "required" => ["password"],
                                    "properties" => [
                                        "password" => ["type" => "string", "writeOnly" => true],
                                        "otp" => ["type" => "string"],
                                    ],
                                ],
                            ],
                        ],
                    ],
                    "responses" => [
                        "200" => ["description" => "Removed"],
                        "403" => ["description" => "Wrong password or code, or not a console session"],
                        "404" => ["description" => "No authenticator app is set up"],
                        "429" => ["description" => "Too many wrong passwords or codes"],
                    ],
                ],
            ],
            "/api/admin-mfa/totp/confirm" => [
                "post" => [
                    "tags" => ["Authentication & Introspection"],
                    "summary" => "Confirm the Authenticator App",
                    "description" => "Console session only. Activates the pending authenticator app with a current code from it.",
                    "security" => [["ConsoleSession" => [], "ConsoleCsrfToken" => []]],
                    "requestBody" => [
                        "required" => true,
                        "content" => [
                            "application/json" => [
                                "schema" => [
                                    "type" => "object",
                                    "required" => ["otp"],
                                    "properties" => [
                                        "otp" => ["type" => "string", "example" => "123456"],
                                    ],
                                ],
                            ],
                        ],
                    ],
                    "responses" => [
                        "200" => [
                            "description" => "The app is active",
                            "content" => ["application/json" => ["schema" => ["type" => "object", "properties" => ["totp" => ['$ref' => "#/components/schemas/AdminTotpStatus"]]]]],
                        ],
                        "403" => ["description" => "Invalid code, expired setup, or not a console session"],
                        "429" => ["description" => "Too many invalid codes"],
                    ],
                ],
            ],
            "/api/auth/whoami" => [
                "get" => [
                    "tags" => ["Authentication & Introspection"],
                    "summary" => "Inspect Current Caller Identity & Effective Scopes",
                    "description" => "Returns the authenticated Admin API Client (or Console Session) details, including `provider_scope`, `allowed_provider_ids`, `can_create_providers`, `provider_permission`, and `user_scope`.",
                    "responses" => [
                        "200" => [
                            "description" => "Authenticated caller context",
                            "content" => [
                                "application/json" => [
                                    "schema" => [
                                        "type" => "object",
                                        "properties" => [
                                            "auth_type" => ["type" => "string", "enum" => ["api_client", "session"]],
                                            "owner" => ["type" => "string"],
                                            "client" => ["anyOf" => [['$ref' => "#/components/schemas/AdminApiClient"], ["type" => "null"]]],
                                        ],
                                    ],
                                ],
                            ],
                        ],
                        "401" => ['$ref' => "#/components/responses/Unauthorized"],
                    ],
                ],
            ],
            "/api/openapi.json" => [
                "get" => [
                    "tags" => ["Authentication & Introspection"],
                    "summary" => "Download OpenAPI 3.1.0 Specification JSON",
                    "security" => [],
                    "parameters" => [
                        [
                            "name" => "download",
                            "in" => "query",
                            "required" => false,
                            "schema" => ["type" => "string", "enum" => ["0", "1"]],
                            "description" => "Set `download=1` to force file attachment download.",
                        ],
                    ],
                    "responses" => [
                        "200" => ["description" => "OpenAPI 3.1.0 JSON document"],
                    ],
                ],
            ],

            // ---------- Admin API Clients Management ----------
            "/api/admin-clients" => [
                "get" => [
                    "tags" => ["Admin API Clients"],
                    "summary" => "List Admin API Clients",
                    "description" => "Lists all programmatic API clients owned by the signed-in administrator (Console session required).",
                    "security" => [["ConsoleSession" => []]],
                    "responses" => [
                        "200" => [
                            "description" => "List of Admin API Clients",
                            "content" => [
                                "application/json" => [
                                    "schema" => [
                                        "type" => "object",
                                        "properties" => [
                                            "clients" => ["type" => "array", "items" => ['$ref' => "#/components/schemas/AdminApiClient"]],
                                        ],
                                    ],
                                ],
                            ],
                        ],
                        "403" => ['$ref' => "#/components/responses/ConsoleSessionRequired"],
                    ],
                ],
                "post" => [
                    "tags" => ["Admin API Clients"],
                    "summary" => "Create Provider-Scoped Admin API Client",
                    "description" => "Creates a programmatic API client scoped to one or more specific providers (`provider_scope: \"selected\"`) or all providers (`provider_scope: \"all\"`). Returns the plaintext `api_token` / `client_secret` **once**.",
                    "security" => [["ConsoleSession" => [], "ConsoleCsrfToken" => []]],
                    "requestBody" => [
                        "required" => true,
                        "content" => [
                            "application/json" => [
                                "schema" => ['$ref' => "#/components/schemas/AdminApiClientCreateRequest"],
                            ],
                        ],
                    ],
                    "responses" => [
                        "201" => [
                            "description" => "Created Admin API Client with one-time `api_token`",
                            "content" => [
                                "application/json" => [
                                    "schema" => [
                                        "type" => "object",
                                        "properties" => [
                                            "client" => ['$ref' => "#/components/schemas/AdminApiClientWithSecret"],
                                        ],
                                    ],
                                ],
                            ],
                        ],
                        "400" => ['$ref' => "#/components/responses/BadRequest"],
                        "403" => ['$ref' => "#/components/responses/ConsoleSessionRequired"],
                    ],
                ],
            ],
            "/api/admin-clients/{clientId}" => [
                "parameters" => [
                    ["name" => "clientId", "in" => "path", "required" => true, "schema" => ["type" => "string"], "description" => "Admin API Client UUID"],
                ],
                "get" => [
                    "tags" => ["Admin API Clients"],
                    "summary" => "Get Admin API Client",
                    "security" => [["ConsoleSession" => []]],
                    "responses" => [
                        "200" => [
                            "description" => "Admin API Client details",
                            "content" => ["application/json" => ["schema" => ["type" => "object", "properties" => ["client" => ['$ref' => "#/components/schemas/AdminApiClient"]]]]],
                        ],
                        "403" => ['$ref' => "#/components/responses/ConsoleSessionRequired"],
                        "404" => ['$ref' => "#/components/responses/NotFound"],
                    ],
                ],
                "patch" => [
                    "tags" => ["Admin API Clients"],
                    "summary" => "Update Admin API Client Scopes, Allowed Providers, or Status",
                    "security" => [["ConsoleSession" => [], "ConsoleCsrfToken" => []]],
                    "requestBody" => [
                        "required" => true,
                        "content" => [
                            "application/json" => ["schema" => ['$ref' => "#/components/schemas/AdminApiClientUpdateRequest"]],
                        ],
                    ],
                    "responses" => [
                        "200" => [
                            "description" => "Updated Admin API Client",
                            "content" => ["application/json" => ["schema" => ["type" => "object", "properties" => ["client" => ['$ref' => "#/components/schemas/AdminApiClient"]]]]],
                        ],
                        "403" => ['$ref' => "#/components/responses/ConsoleSessionRequired"],
                    ],
                ],
                "put" => [
                    "tags" => ["Admin API Clients"],
                    "summary" => "Replace/Update Admin API Client Configuration",
                    "security" => [["ConsoleSession" => [], "ConsoleCsrfToken" => []]],
                    "requestBody" => [
                        "required" => true,
                        "content" => [
                            "application/json" => ["schema" => ['$ref' => "#/components/schemas/AdminApiClientUpdateRequest"]],
                        ],
                    ],
                    "responses" => [
                        "200" => ["description" => "Updated Admin API Client"],
                        "403" => ['$ref' => "#/components/responses/ConsoleSessionRequired"],
                    ],
                ],
                "delete" => [
                    "tags" => ["Admin API Clients"],
                    "summary" => "Delete Admin API Client",
                    "security" => [["ConsoleSession" => [], "ConsoleCsrfToken" => []]],
                    "responses" => [
                        "200" => ["description" => "Deleted"],
                        "403" => ['$ref' => "#/components/responses/ConsoleSessionRequired"],
                        "404" => ['$ref' => "#/components/responses/NotFound"],
                    ],
                ],
            ],
            "/api/admin-clients/{clientId}/rotate-secret" => [
                "post" => [
                    "tags" => ["Admin API Clients"],
                    "summary" => "Rotate Admin API Client Secret / Token",
                    "security" => [["ConsoleSession" => [], "ConsoleCsrfToken" => []]],
                    "parameters" => [
                        ["name" => "clientId", "in" => "path", "required" => true, "schema" => ["type" => "string"]],
                    ],
                    "responses" => [
                        "200" => [
                            "description" => "Rotated secret (returned once)",
                            "content" => [
                                "application/json" => [
                                    "schema" => ["type" => "object", "properties" => ["client" => ['$ref' => "#/components/schemas/AdminApiClientWithSecret"]]],
                                ],
                            ],
                        ],
                        "403" => ['$ref' => "#/components/responses/ConsoleSessionRequired"],
                    ],
                ],
            ],
            "/api/admin-audit-logs" => [
                "get" => [
                    "tags" => ["Audit Logs & Workload JWTs"],
                    "summary" => "List Administrator Audit Log",
                    "description" => "A console session reads the signed-in administrator's log; an Admin API client needs `can_read_admin_audit` and reads its owner's log (other clients get `403`). Administrative events: console logins (including failed attempts with this username), Admin API client changes and secret rotations, `/api/token` mints (jti, sub, aud, exp, kid and extra claim names), provider, key, certificate, client, application, user, group, SCIM token and connector changes. Each entry names the actor (session administrator, API client or legacy key owner), source IP and user agent. Secrets are never recorded. Entries survive the deletion of the provider they concern.\n\n" .
                        "Retention by `audit_class`: `security` entries (every change, sign-in, mint and alert) are kept for 365 days; beyond the newest 20000 of an administrator only entries older than 90 days are removed, so no actor can push its own recent actions out of the log. `routine` entries (`admin_client.token_issued`, one per client credentials exchange) keep the newest 2000 per administrator, and `untrusted` entries (unauthenticated failures, such as failed sign-ins with this username) the newest 500 per administrator; both expire after 90 days and never remove entries of another class.\n\n" .
                        "Collecting the log (for example into a SIEM): pass `since_id=0` first, then the largest `id` received. With `since_id` the entries come oldest first and only those with a greater `id`, so no entry is skipped; an empty `logs` array means there is nothing new. Reading the log is not itself recorded.",
                    "security" => [
                        ["ConsoleSession" => []],
                        ["BearerToken" => []],
                        ["ApiKeyHeader" => []],
                        ["BasicClientCredentials" => []],
                        ["OAuth2ClientCredentials" => []],
                    ],
                    "parameters" => [
                        ["name" => "limit", "in" => "query", "required" => false, "schema" => ["type" => "integer", "default" => 100, "minimum" => 1, "maximum" => 500]],
                        ["name" => "since_id", "in" => "query", "required" => false, "schema" => ["type" => "integer", "minimum" => 0], "description" => "Return the entries with a greater `id`, oldest first (at most `limit`). Without it, the newest entries come first. Anything but digits is rejected with `400`."],
                    ],
                    "responses" => [
                        "200" => [
                            "description" => "Audit entries: newest first, or oldest first with `since_id`",
                            "content" => [
                                "application/json" => [
                                    "schema" => [
                                        "type" => "object",
                                        "properties" => [
                                            "logs" => ["type" => "array", "items" => ['$ref' => "#/components/schemas/AdminAuditLogEntry"]],
                                        ],
                                    ],
                                ],
                            ],
                        ],
                        "400" => ['$ref' => "#/components/responses/BadRequest"],
                        "403" => [
                            "description" => "An Admin API client without `can_read_admin_audit`",
                            "content" => ["application/json" => ["schema" => ['$ref' => "#/components/schemas/ErrorResponse"]]],
                        ],
                    ],
                ],
            ],

            // ---------- IP Allowlist ----------
            "/api/ip-allowlist" => [
                "get" => [
                    "tags" => ["IP Allowlist"],
                    "summary" => "Get the IP Allowlist Status",
                    "description" => "Console session only, and only for the administrators in `ip_allowlist_admins` when the operator sets it (by default every console administrator). The IP allowlist as the server applies it: its `state` (`disabled`, `active`, or `deny_all` when every request is refused), whether it is enforcing or report-only, where it is set (`source`) and whether config.php loads; the usable ranges with their labels, and the entries it ignores (`problems`); the caller's own address and the decision the allowlist makes for it (`viewer`, with an entry that would allow it); configuration `warnings`; `trusted_proxies`; and the size and retention of the blocked-request log (entries past the retention period are deleted when this is read). No filesystem path is returned.\n\n" .
                        "Ranges are never set through the API: only in config.php (`ip_allowlist`) or the `OIDC_IP_ALLOWLIST` environment variable.",
                    "security" => [["ConsoleSession" => []]],
                    "responses" => [
                        "200" => [
                            "description" => "IP allowlist status",
                            "content" => ["application/json" => ["schema" => ['$ref' => "#/components/schemas/IpAllowlistStatus"]]],
                        ],
                        "401" => ['$ref' => "#/components/responses/Unauthorized"],
                        "403" => [
                            "description" => "Admin API clients and administrators not listed in ip_allowlist_admins",
                            "content" => ["application/json" => ["schema" => ['$ref' => "#/components/schemas/ErrorResponse"]]],
                        ],
                    ],
                ],
            ],
            "/api/ip-allowlist/blocked-requests" => [
                "get" => [
                    "tags" => ["IP Allowlist"],
                    "summary" => "List or Export Blocked Requests",
                    "description" => "Console session only, and only for the administrators in `ip_allowlist_admins` when the operator sets it. The requests the IP allowlist refused and, in report-only mode, those it would have refused (`enforced: false`). Each entry covers one client address (an IPv6 /64), reason, report-only state and hour: the number of requests (`hits`), the first and the last request (method and path), and the Host header and user agent of the last one, plus, behind a trusted proxy, its address and the X-Forwarded-For header. Query strings, request bodies, cookies and other headers are never stored.\n\n" .
                        "JSON answers one page, newest entry first: `total` counts every entry that matches the filters, and `next_cursor`, sent back as `cursor`, fetches the next page. `format=csv` downloads every matching entry instead (`limit` and `cursor` do not apply), newest first and at most the newest 100000, as the attachment `blocked-requests-<UTC time>.csv`; cells that start with `=`, `+`, `-`, `@`, a tab or a carriage return get a leading `'`, so spreadsheets do not run them as formulas. Every export is recorded in the administrator audit log (`ip_allowlist.log_exported`).\n\n" .
                        "Entries whose last request is older than `ip_allowlist_log_retention_days` (default 30) are deleted, and the log never grows past `ip_allowlist_log_max_mb` (default 32 MiB): when it is full, the oldest entries make room.",
                    "security" => [["ConsoleSession" => []]],
                    "parameters" => [
                        ["name" => "ip", "in" => "query", "required" => false, "schema" => ["type" => "string", "example" => "203.0.113.0/24"], "description" => "An IPv4 or IPv6 address or CIDR block: entries whose address is inside it. IPv6 is matched per /64 (entries are kept per /64), so an IPv6 address or a prefix longer than /64 matches its whole /64."],
                        ["name" => "since", "in" => "query", "required" => false, "schema" => ["type" => "string", "example" => "2026-11-26T09:00:00Z"], "description" => "Entries whose last request is at or after this time: an ISO 8601 date or date-time (UTC unless it has an offset), or Unix seconds."],
                        ["name" => "until", "in" => "query", "required" => false, "schema" => ["type" => "string", "example" => "2026-11-26T18:00:00Z"], "description" => "Entries whose first request is at or before this time, in the formats of `since`."],
                        ["name" => "reason", "in" => "query", "required" => false, "schema" => ["type" => "string", "enum" => $ipAllowlistReasons], "description" => $ipAllowlistReasonText . "."],
                        ["name" => "enforced", "in" => "query", "required" => false, "schema" => ["type" => "string", "enum" => ["0", "1"]], "description" => "`1`: refused requests; `0`: report-only entries (requests that were served and would have been refused)."],
                        ["name" => "limit", "in" => "query", "required" => false, "schema" => ["type" => "integer", "default" => 100, "minimum" => 1, "maximum" => 500], "description" => "Entries per page (JSON only)."],
                        ["name" => "cursor", "in" => "query", "required" => false, "schema" => ["type" => "string"], "description" => "The `next_cursor` of the previous page (JSON only)."],
                        ["name" => "format", "in" => "query", "required" => false, "schema" => ["type" => "string", "enum" => ["json", "csv"], "default" => "json"]],
                    ],
                    "responses" => [
                        "200" => [
                            "description" => "One page of entries, newest first, or with `format=csv` every matching entry as a CSV attachment",
                            "content" => [
                                "application/json" => [
                                    "schema" => [
                                        "type" => "object",
                                        "properties" => [
                                            "entries" => ["type" => "array", "items" => ['$ref' => "#/components/schemas/BlockedRequestEntry"]],
                                            "next_cursor" => ["type" => ["string", "null"], "example" => "1233", "description" => "Send as `cursor` for the next page; `null` on the last page"],
                                            "total" => ["type" => "integer", "example" => 1234, "description" => "Entries that match the filters"],
                                        ],
                                    ],
                                ],
                                "text/csv" => [
                                    "schema" => [
                                        "type" => "string",
                                        "description" => "UTF-8 CSV with the header row `id,hour_start_utc,first_seen_utc,last_seen_utc,hits,address,address_key,peer_address,forwarded_for,reason,enforced,first_method,first_path,last_method,last_path,host,user_agent`; times are UTC and `enforced` is `1` or `0`.",
                                    ],
                                ],
                            ],
                        ],
                        "400" => ['$ref' => "#/components/responses/BadRequest"],
                        "401" => ['$ref' => "#/components/responses/Unauthorized"],
                        "403" => [
                            "description" => "Admin API clients and administrators not listed in ip_allowlist_admins",
                            "content" => ["application/json" => ["schema" => ['$ref' => "#/components/schemas/ErrorResponse"]]],
                        ],
                        "503" => [
                            "description" => "The blocked-request log is unavailable",
                            "content" => ["application/json" => ["schema" => ['$ref' => "#/components/schemas/ErrorResponse"]]],
                        ],
                    ],
                ],
                "delete" => [
                    "tags" => ["IP Allowlist"],
                    "summary" => "Purge Blocked Requests",
                    "description" => "Console session only, and only for the administrators in `ip_allowlist_admins` when the operator sets it. Needs the current `password` of the signed-in administrator, so a borrowed session cannot wipe the record (`403` when it is wrong, `429` after 5 wrong passwords within 15 minutes). Send exactly one of `all: true`, which deletes every entry, or at least one filter (`ip`, `since`, `until`, `reason`, `enforced`, as for `GET`), which deletes the matching entries; both or neither answer `400`. Audited as `ip_allowlist.log_purged`, with the scope, the filters and the number of entries deleted.",
                    "security" => [["ConsoleSession" => [], "ConsoleCsrfToken" => []]],
                    "requestBody" => [
                        "required" => true,
                        "content" => [
                            "application/json" => [
                                "schema" => [
                                    "type" => "object",
                                    "required" => ["password"],
                                    "properties" => [
                                        "password" => ["type" => "string", "writeOnly" => true, "description" => "Current console password of the signed-in administrator"],
                                        "all" => ["type" => "boolean", "description" => "`true` deletes every entry; send no filter with it"],
                                        "ip" => ["type" => "string", "example" => "203.0.113.0/24", "description" => "Entries of this IPv4 or IPv6 address or CIDR block (IPv6 per /64)"],
                                        "since" => ["type" => ["string", "integer"], "description" => "Entries whose last request is at or after this time: an ISO 8601 date or date-time, or Unix seconds"],
                                        "until" => ["type" => ["string", "integer"], "description" => "Entries whose first request is at or before this time, in the formats of `since`"],
                                        "reason" => ["type" => "string", "enum" => $ipAllowlistReasons],
                                        "enforced" => ["type" => ["boolean", "integer", "string"], "description" => "`true` (also `1`, `\"1\"`, `\"true\"`): refused requests; `false` (also `0`, `\"0\"`, `\"false\"`): report-only entries"],
                                    ],
                                ],
                            ],
                        ],
                    ],
                    "responses" => [
                        "200" => [
                            "description" => "The entries are deleted",
                            "content" => ["application/json" => ["schema" => ["type" => "object", "properties" => ["deleted" => ["type" => "integer", "example" => 1234, "description" => "Number of entries deleted"]]]]],
                        ],
                        "400" => ['$ref' => "#/components/responses/BadRequest"],
                        "401" => ['$ref' => "#/components/responses/Unauthorized"],
                        "403" => [
                            "description" => "Wrong password, missing or wrong CSRF token, cross-origin request, Admin API client, or an administrator not listed in ip_allowlist_admins",
                            "content" => ["application/json" => ["schema" => ['$ref' => "#/components/schemas/ErrorResponse"]]],
                        ],
                        "429" => ["description" => "Too many wrong passwords"],
                        "503" => [
                            "description" => "The blocked-request log is unavailable",
                            "content" => ["application/json" => ["schema" => ['$ref' => "#/components/schemas/ErrorResponse"]]],
                        ],
                    ],
                ],
            ],

            // ---------- Identity Providers ----------
            "/api/providers" => [
                "get" => [
                    "tags" => ["Identity Providers"],
                    "summary" => "List Accessible Identity Providers",
                    "description" => "Returns all Identity Providers accessible to the caller (automatically filtered to `allowed_provider_ids` when called by a provider-scoped API client).",
                    "responses" => [
                        "200" => [
                            "description" => "Array of Identity Providers",
                            "content" => [
                                "application/json" => [
                                    "schema" => [
                                        "type" => "object",
                                        "properties" => [
                                            "providers" => ["type" => "array", "items" => ['$ref' => "#/components/schemas/Provider"]],
                                        ],
                                    ],
                                ],
                            ],
                        ],
                    ],
                ],
                "post" => [
                    "tags" => ["Identity Providers"],
                    "summary" => "Create Identity Provider",
                    "description" => "Creates a new OIDC 1.0 + SAML 2.0 Identity Provider. Requires `provider_scope='all'` or `can_create_providers=true` (when `provider_scope='selected'`, the newly created provider is automatically added to the API client's `allowed_provider_ids`). The provider ID (`idpId`, used in every public URL) is global and built from the owner's username and the provider name: `<owner>-<name>`, percent-encoded, with every `-` of the name replaced by `_` (`staging-idp` gives `admin-staging_idp`), so the owner is always the part before the last `-` and no administrator can take an ID that another administrator's provider names would produce. Providers created earlier keep their ID; the operator can restore the old IDs (the name's `-` kept) with `OIDC_LEGACY_PROVIDER_ID_FORMAT=1`. A name whose ID equals another provider's ID, ignoring case and percent-encoding, is rejected with `409`. Importing a private key (`keyMode: \"paste\"`) requires `can_mint_tokens` for API clients.",
                    "requestBody" => [
                        "required" => true,
                        "content" => [
                            "application/json" => ["schema" => ['$ref' => "#/components/schemas/ProviderCreateRequest"]],
                        ],
                    ],
                    "responses" => [
                        "201" => [
                            "description" => "Created Identity Provider",
                            "content" => ["application/json" => ["schema" => ['$ref' => "#/components/schemas/Provider"]]],
                        ],
                        "400" => ['$ref' => "#/components/responses/BadRequest"],
                        "403" => ['$ref' => "#/components/responses/Forbidden"],
                        "409" => ["description" => "Provider name already exists, or a provider with this ID already exists"],
                    ],
                ],
            ],
            "/api/providers/check-name" => [
                "get" => [
                    "tags" => ["Identity Providers"],
                    "summary" => "Check a New Provider Name",
                    "description" => "Tells whether the caller already has a provider with this name, or whether the ID a new provider with this name would get is already taken by any provider. `idpId` is that ID.",
                    "parameters" => [
                        ["name" => "name", "in" => "query", "required" => true, "schema" => ["type" => "string"]],
                    ],
                    "responses" => [
                        "200" => [
                            "description" => "Availability of the name",
                            "content" => [
                                "application/json" => [
                                    "schema" => [
                                        "type" => "object",
                                        "properties" => [
                                            "exists" => ["type" => "boolean"],
                                            "idpId" => ["type" => "string", "example" => "admin-staging_idp", "description" => "ID a provider created with this name would get (empty for an empty name)"],
                                        ],
                                    ],
                                ],
                            ],
                        ],
                    ],
                ],
            ],
            "/api/providers/{providerId}/policy" => [
                "parameters" => [['$ref' => "#/components/parameters/ProviderIdOrSlug"]],
                "patch" => [
                    "tags" => ["Identity Providers"],
                    "summary" => "Set Provider Default Sign-On Policy",
                    "requestBody" => [
                        "required" => true,
                        "content" => [
                            "application/json" => [
                                "schema" => [
                                    "type" => "object",
                                    "required" => ["default_auth_policy"],
                                    "properties" => [
                                        "default_auth_policy" => ["type" => "string", "enum" => ["flexible", "touchid_only", "mfa"]],
                                    ],
                                ],
                            ],
                        ],
                    ],
                    "responses" => [
                        "200" => ["description" => "Policy updated"],
                        "400" => ["description" => "`default_auth_policy` missing or not one of the listed values"],
                    ],
                ],
            ],
            "/api/providers/{providerId}/ttl" => [
                "parameters" => [['$ref' => "#/components/parameters/ProviderIdOrSlug"]],
                "patch" => [
                    "tags" => ["Signing Keys (JWKS)"],
                    "summary" => "Set Signing Key TTL (automatic rotation interval)",
                    "requestBody" => [
                        "required" => true,
                        "content" => [
                            "application/json" => [
                                "schema" => [
                                    "type" => "object",
                                    "required" => ["ttl"],
                                    "properties" => [
                                        "ttl" => ["type" => ["string", "integer"], "example" => "12h", "description" => "At least 300 seconds and at most 365 days. A non-zero rotation lead time must stay at least 300 seconds shorter than the TTL."],
                                    ],
                                ],
                            ],
                        ],
                    ],
                    "responses" => [
                        "200" => ["description" => "`key_ttl_seconds` updated"],
                        "400" => ['$ref' => "#/components/responses/BadRequest"],
                    ],
                ],
            ],
            "/api/providers/{providerId}/expired-retention" => [
                "parameters" => [['$ref' => "#/components/parameters/ProviderIdOrSlug"]],
                "patch" => [
                    "tags" => ["Signing Keys (JWKS)"],
                    "summary" => "Set How Long Expired Keys Stay Published",
                    "requestBody" => [
                        "required" => true,
                        "content" => [
                            "application/json" => [
                                "schema" => [
                                    "type" => "object",
                                    "required" => ["retention"],
                                    "properties" => [
                                        "retention" => ["type" => ["string", "integer"], "example" => "1h", "description" => "0 to 365 days. A key also stays published until every token it signed has expired."],
                                    ],
                                ],
                            ],
                        ],
                    ],
                    "responses" => [
                        "200" => ["description" => "`expired_key_retention_seconds` updated"],
                        "400" => ['$ref' => "#/components/responses/BadRequest"],
                    ],
                ],
            ],
            "/api/providers/{providerId}/rotation-lead-time" => [
                "parameters" => [['$ref' => "#/components/parameters/ProviderIdOrSlug"]],
                "patch" => [
                    "tags" => ["Signing Keys (JWKS)"],
                    "summary" => "Set Key Rotation Lead Time",
                    "requestBody" => [
                        "required" => true,
                        "content" => [
                            "application/json" => [
                                "schema" => [
                                    "type" => "object",
                                    "required" => ["leadTime"],
                                    "properties" => [
                                        "leadTime" => ["type" => ["string", "integer"], "example" => "10m", "description" => "0, or at least 300 seconds shorter than the key TTL: automatic rotation generates a new key every TTL minus lead time, and that interval may not be shorter than 300 seconds."],
                                    ],
                                ],
                            ],
                        ],
                    ],
                    "responses" => [
                        "200" => ["description" => "`key_rotation_lead_time_seconds` updated"],
                        "400" => ['$ref' => "#/components/responses/BadRequest"],
                    ],
                ],
            ],
            "/api/providers/{providerId}" => [
                "parameters" => [
                    ['$ref' => "#/components/parameters/ProviderIdOrSlug"],
                ],
                "get" => [
                    "tags" => ["Identity Providers"],
                    "summary" => "Get Identity Provider Configuration",
                    "responses" => [
                        "200" => [
                            "description" => "Provider details",
                            "content" => ["application/json" => ["schema" => ["type" => "object", "properties" => ["provider" => ['$ref' => "#/components/schemas/Provider"]]]]],
                        ],
                        "403" => ['$ref' => "#/components/responses/Forbidden"],
                        "404" => ['$ref' => "#/components/responses/NotFound"],
                    ],
                ],
                "patch" => [
                    "tags" => ["Identity Providers"],
                    "summary" => "Modify Identity Provider Configuration",
                    "description" => "Updates one or more provider-level settings (`default_auth_policy`, `key_ttl`, `expired_key_retention`, `key_rotation_lead_time`, `active_kid`) in a single request. The key TTL must be at least 300 seconds, and a non-zero rotation lead time must stay at least 300 seconds shorter than it (automatic rotation generates a new key every TTL minus lead time). Setting `active_kid` also sets the provider `alg` to that key's algorithm.",
                    "requestBody" => [
                        "required" => true,
                        "content" => [
                            "application/json" => ["schema" => ['$ref' => "#/components/schemas/ProviderUpdateRequest"]],
                        ],
                    ],
                    "responses" => [
                        "200" => [
                            "description" => "Updated Provider",
                            "content" => ["application/json" => ["schema" => ["type" => "object", "properties" => ["provider" => ['$ref' => "#/components/schemas/Provider"]]]]],
                        ],
                        "403" => ['$ref' => "#/components/responses/Forbidden"],
                    ],
                ],
                "put" => [
                    "tags" => ["Identity Providers"],
                    "summary" => "Update Identity Provider Configuration",
                    "requestBody" => [
                        "required" => true,
                        "content" => [
                            "application/json" => ["schema" => ['$ref' => "#/components/schemas/ProviderUpdateRequest"]],
                        ],
                    ],
                    "responses" => [
                        "200" => ["description" => "Updated Provider"],
                    ],
                ],
                "delete" => [
                    "tags" => ["Identity Providers"],
                    "summary" => "Delete Identity Provider",
                    "responses" => [
                        "200" => ["description" => "Provider deleted"],
                        "403" => ['$ref' => "#/components/responses/Forbidden"],
                        "404" => ['$ref' => "#/components/responses/NotFound"],
                    ],
                ],
            ],

            // ---------- SAML 2.0 Applications & Metadata ----------
            "/api/saml/parse-sp-metadata" => [
                "post" => [
                    "tags" => ["SAML 2.0 Applications & Metadata"],
                    "summary" => "Parse SAML 2.0 SP Metadata XML",
                    "description" => "Parses a raw `<md:EntityDescriptor>` Service Provider XML document and extracts Entity ID, ACS URLs, signing/encryption X.509 certificates, NameID formats, and `<md:RequestedAttribute>` mappings.",
                    "requestBody" => [
                        "required" => true,
                        "content" => [
                            "application/json" => [
                                "schema" => [
                                    "type" => "object",
                                    "required" => ["xml"],
                                    "properties" => [
                                        "xml" => ["type" => "string", "description" => "Raw SP Metadata XML string"],
                                    ],
                                ],
                            ],
                        ],
                    ],
                    "responses" => [
                        "200" => ["description" => "Parsed SAML SP configuration object"],
                    ],
                ],
            ],
            "/api/providers/{providerId}/saml-apps" => [
                "parameters" => [['$ref' => "#/components/parameters/ProviderIdOrSlug"]],
                "get" => [
                    "tags" => ["SAML 2.0 Applications & Metadata"],
                    "summary" => "List SAML 2.0 Applications on Provider",
                    "responses" => [
                        "200" => [
                            "description" => "SAML 2.0 applications",
                            "content" => [
                                "application/json" => [
                                    "schema" => ["type" => "object", "properties" => ["apps" => ["type" => "array", "items" => ['$ref' => "#/components/schemas/SamlApp"]]]],
                                ],
                            ],
                        ],
                    ],
                ],
                "post" => [
                    "tags" => ["SAML 2.0 Applications & Metadata"],
                    "summary" => "Create SAML 2.0 Application (Explicit JSON or Inline SP Metadata XML)",
                    "description" => "Creates a SAML 2.0 Service Provider integration. You may either supply explicit fields (`name`, `sp_entity_id`, `acs_url`, ...) OR pass `sp_metadata_xml` with optional overrides (e.g. `auth_policy: \"touchid_only\"`).",
                    "requestBody" => [
                        "required" => true,
                        "content" => [
                            "application/json" => ["schema" => ['$ref' => "#/components/schemas/SamlAppInput"]],
                        ],
                    ],
                    "responses" => [
                        "201" => [
                            "description" => "Created SAML 2.0 Application",
                            "content" => ["application/json" => ["schema" => ["type" => "object", "properties" => ["app" => ['$ref' => "#/components/schemas/SamlApp"]]]]],
                        ],
                        "400" => ['$ref' => "#/components/responses/BadRequest"],
                        "403" => ['$ref' => "#/components/responses/Forbidden"],
                    ],
                ],
            ],
            "/api/providers/{providerId}/saml-apps/{appId}" => [
                "parameters" => [
                    ['$ref' => "#/components/parameters/ProviderIdOrSlug"],
                    ["name" => "appId", "in" => "path", "required" => true, "schema" => ["type" => "string"], "description" => "SAML App UUID"],
                ],
                "get" => [
                    "tags" => ["SAML 2.0 Applications & Metadata"],
                    "summary" => "Get SAML 2.0 Application",
                    "responses" => [
                        "200" => [
                            "description" => "SAML App details",
                            "content" => ["application/json" => ["schema" => ["type" => "object", "properties" => ["app" => ['$ref' => "#/components/schemas/SamlApp"]]]]],
                        ],
                        "404" => ['$ref' => "#/components/responses/NotFound"],
                    ],
                ],
                "patch" => [
                    "tags" => ["SAML 2.0 Applications & Metadata"],
                    "summary" => "Partially Update SAML 2.0 Application",
                    "requestBody" => [
                        "required" => true,
                        "content" => ["application/json" => ["schema" => ['$ref' => "#/components/schemas/SamlAppInput"]]],
                    ],
                    "responses" => [
                        "200" => [
                            "description" => "Updated SAML App",
                            "content" => ["application/json" => ["schema" => ["type" => "object", "properties" => ["app" => ['$ref' => "#/components/schemas/SamlApp"]]]]],
                        ],
                    ],
                ],
                "put" => [
                    "tags" => ["SAML 2.0 Applications & Metadata"],
                    "summary" => "Update SAML 2.0 Application",
                    "requestBody" => [
                        "required" => true,
                        "content" => ["application/json" => ["schema" => ['$ref' => "#/components/schemas/SamlAppInput"]]],
                    ],
                    "responses" => ["200" => ["description" => "Updated SAML App"]],
                ],
                "delete" => [
                    "tags" => ["SAML 2.0 Applications & Metadata"],
                    "summary" => "Delete SAML 2.0 Application",
                    "responses" => [
                        "200" => ["description" => "Deleted"],
                        "404" => ['$ref' => "#/components/responses/NotFound"],
                    ],
                ],
            ],
            "/api/providers/{providerId}/saml-certs" => [
                "get" => [
                    "tags" => ["SAML 2.0 Applications & Metadata"],
                    "summary" => "Get Provider SAML 2.0 Signing Certificate & IdP Metadata XML",
                    "description" => "Returns the active certificate, every certificate of the provider (`certs`, each with `state` `active`, `next` or `retired` and `retired_at`), hosted metadata URLs, and the IdP metadata XML. The metadata lists the active certificate first, then a staged (`next`) certificate and certificates retired within the last 30 days, so SPs can roll over.\n\n" .
                        "`active_cert` and every entry of `certs` carry their expiry status: `expired` (boolean), `expires_in_days` (whole days left, negative once expired; null when the expiry is unknown) and `expires_soon` (not expired and under 30 days left, or under a third of the validity period for a certificate valid for less than 90 days). An expired active certificate keeps signing, so SPs that pinned it keep working; rotate it.",
                    "parameters" => [['$ref' => "#/components/parameters/ProviderIdOrSlug"]],
                    "responses" => [
                        "200" => [
                            "description" => "Active SAML X.509 certificate, all certificates with their states and expiry status, hosted metadata URLs, and raw IdP Metadata XML",
                        ],
                    ],
                ],
            ],
            "/api/providers/{providerId}/saml-certs/rotate" => [
                "post" => [
                    "tags" => ["SAML 2.0 Applications & Metadata"],
                    "summary" => "Create a New Provider SAML 2.0 X.509 Signing Certificate",
                    "description" => "By default the new certificate is staged as `next`: it is published in the metadata but signs nothing until it is activated (`POST .../saml-certs/{certId}/activate`), so SPs can import it first. With `activate: true` it signs at once; the previous certificate becomes `retired` and stays published for 30 days. An earlier staged certificate is retired.",
                    "parameters" => [['$ref' => "#/components/parameters/ProviderIdOrSlug"]],
                    "requestBody" => [
                        "required" => false,
                        "content" => [
                            "application/json" => [
                                "schema" => [
                                    "type" => "object",
                                    "properties" => [
                                        "valid_days" => ["type" => "integer", "default" => 3650, "minimum" => 30, "maximum" => 3650],
                                        "activate" => ["type" => "boolean", "default" => false, "description" => "Sign with the new certificate immediately instead of staging it as `next`"],
                                    ],
                                ],
                            ],
                        ],
                    ],
                    "responses" => [
                        "201" => ["description" => "The new certificate (`state` is `next`, or `active` with `activate: true`)"],
                        "400" => ["description" => "`valid_days` outside 30-3650"],
                    ],
                ],
            ],
            "/api/providers/{providerId}/saml-certs/{certId}/activate" => [
                "post" => [
                    "tags" => ["SAML 2.0 Applications & Metadata"],
                    "summary" => "Activate a Staged or Recently Retired SAML Certificate",
                    "description" => "Makes a `next` certificate, or one retired less than 30 days ago, the active signing certificate; the current one becomes `retired`. Expired certificates, and certificates whose private key has been removed, cannot be activated.",
                    "parameters" => [
                        ['$ref' => "#/components/parameters/ProviderIdOrSlug"],
                        ["name" => "certId", "in" => "path", "required" => true, "schema" => ["type" => "string", "format" => "uuid"]],
                    ],
                    "responses" => [
                        "200" => ["description" => "The activated certificate"],
                        "400" => ["description" => "The certificate cannot be activated (expired, retired too long ago, or its private key has been removed)"],
                        "404" => ['$ref' => "#/components/responses/NotFound"],
                    ],
                ],
            ],
            "/api/providers/{providerId}/saml-certs/{certId}" => [
                "delete" => [
                    "tags" => ["SAML 2.0 Applications & Metadata"],
                    "summary" => "Delete a Staged or Retired SAML Certificate",
                    "description" => "Removes the certificate from the metadata at once, for example after a key compromise. The active certificate cannot be deleted (`400`); activate or rotate to another certificate first.",
                    "parameters" => [
                        ['$ref' => "#/components/parameters/ProviderIdOrSlug"],
                        ["name" => "certId", "in" => "path", "required" => true, "schema" => ["type" => "string", "format" => "uuid"]],
                    ],
                    "responses" => [
                        "200" => ["description" => "Deleted"],
                        "400" => ["description" => "The certificate is the active one"],
                        "404" => ['$ref' => "#/components/responses/NotFound"],
                    ],
                ],
            ],

            // ---------- OIDC 1.0 Clients ----------
            "/api/providers/{providerId}/oidc-clients" => [
                "parameters" => [['$ref' => "#/components/parameters/ProviderIdOrSlug"]],
                "get" => [
                    "tags" => ["OIDC 1.0 Clients"],
                    "summary" => "List OIDC 1.0 Relying Party Clients",
                    "responses" => [
                        "200" => [
                            "description" => "OIDC Clients",
                            "content" => [
                                "application/json" => [
                                    "schema" => ["type" => "object", "properties" => ["clients" => ["type" => "array", "items" => ['$ref' => "#/components/schemas/OidcClient"]]]],
                                ],
                            ],
                        ],
                    ],
                ],
                "post" => [
                    "tags" => ["OIDC 1.0 Clients"],
                    "summary" => "Create OIDC 1.0 Client",
                    "description" => "Creates a confidential or public (PKCE) OIDC client. For confidential clients, `client_secret` is returned **once** in the `201` response. API clients need `can_mint_tokens` to create a confidential client that can use the `client_credentials` grant (every confidential client can while the operator sets `OIDC_LEGACY_OAUTH_FLOWS=1`): its access tokens carry the chosen `client_id` as their subject.",
                    "requestBody" => [
                        "required" => true,
                        "content" => ["application/json" => ["schema" => ['$ref' => "#/components/schemas/OidcClientInput"]]],
                    ],
                    "responses" => [
                        "201" => [
                            "description" => "Created OIDC Client",
                            "content" => ["application/json" => ["schema" => ["type" => "object", "properties" => ["client" => ['$ref' => "#/components/schemas/OidcClient"]]]]],
                        ],
                        "400" => ['$ref' => "#/components/responses/BadRequest"],
                        "403" => ['$ref' => "#/components/responses/Forbidden"],
                        "409" => ["description" => "`client_id` already in use on this provider"],
                    ],
                ],
            ],
            "/api/providers/{providerId}/oidc-clients/{clientId}" => [
                "parameters" => [
                    ['$ref' => "#/components/parameters/ProviderIdOrSlug"],
                    ["name" => "clientId", "in" => "path", "required" => true, "schema" => ["type" => "string"], "description" => "OIDC Client DB UUID or OAuth `client_id`"],
                ],
                "get" => [
                    "tags" => ["OIDC 1.0 Clients"],
                    "summary" => "Get OIDC 1.0 Client",
                    "responses" => [
                        "200" => [
                            "description" => "OIDC Client details",
                            "content" => ["application/json" => ["schema" => ["type" => "object", "properties" => ["client" => ['$ref' => "#/components/schemas/OidcClient"]]]]],
                        ],
                        "404" => ['$ref' => "#/components/responses/NotFound"],
                    ],
                ],
                "patch" => [
                    "tags" => ["OIDC 1.0 Clients"],
                    "summary" => "Partially Update OIDC 1.0 Client",
                    "description" => "API clients need `can_mint_tokens` when the client, as updated, can use the `client_credentials` grant.",
                    "requestBody" => [
                        "required" => true,
                        "content" => ["application/json" => ["schema" => ['$ref' => "#/components/schemas/OidcClientInput"]]],
                    ],
                    "responses" => [
                        "200" => [
                            "description" => "Updated OIDC Client",
                            "content" => ["application/json" => ["schema" => ["type" => "object", "properties" => ["client" => ['$ref' => "#/components/schemas/OidcClient"]]]]],
                        ],
                        "403" => ['$ref' => "#/components/responses/Forbidden"],
                        "409" => ["description" => "`client_id` already in use on this provider"],
                    ],
                ],
                "put" => [
                    "tags" => ["OIDC 1.0 Clients"],
                    "summary" => "Update OIDC 1.0 Client",
                    "description" => "API clients need `can_mint_tokens` when the client, as updated, can use the `client_credentials` grant.",
                    "requestBody" => [
                        "required" => true,
                        "content" => ["application/json" => ["schema" => ['$ref' => "#/components/schemas/OidcClientInput"]]],
                    ],
                    "responses" => [
                        "200" => ["description" => "Updated OIDC Client"],
                        "403" => ['$ref' => "#/components/responses/Forbidden"],
                        "409" => ["description" => "`client_id` already in use on this provider"],
                    ],
                ],
                "delete" => [
                    "tags" => ["OIDC 1.0 Clients"],
                    "summary" => "Delete OIDC 1.0 Client",
                    "responses" => ["200" => ["description" => "Deleted"]],
                ],
            ],
            "/api/providers/{providerId}/oidc-clients/{clientId}/rotate-secret" => [
                "post" => [
                    "tags" => ["OIDC 1.0 Clients"],
                    "summary" => "Rotate OIDC Client Secret",
                    "description" => "API clients need `can_mint_tokens` when the client can use the `client_credentials` grant.",
                    "parameters" => [
                        ['$ref' => "#/components/parameters/ProviderIdOrSlug"],
                        ["name" => "clientId", "in" => "path", "required" => true, "schema" => ["type" => "string"]],
                    ],
                    "responses" => [
                        "200" => [
                            "description" => "Client with newly rotated one-time `client_secret`",
                            "content" => ["application/json" => ["schema" => ["type" => "object", "properties" => ["client" => ['$ref' => "#/components/schemas/OidcClient"]]]]],
                        ],
                        "403" => ['$ref' => "#/components/responses/Forbidden"],
                    ],
                ],
            ],

            // ---------- Signing Keys (JWKS) ----------
            "/api/providers/{providerId}/keys" => [
                "parameters" => [['$ref' => "#/components/parameters/ProviderIdOrSlug"]],
                "get" => [
                    "tags" => ["Signing Keys (JWKS)"],
                    "summary" => "List OIDC/JWT Signing Keys",
                    "responses" => ["200" => ["description" => "Keys and `active_kid`"]],
                ],
                "post" => [
                    "tags" => ["Signing Keys (JWKS)"],
                    "summary" => "Generate or Import OIDC/JWT Signing Key",
                    "description" => "Adds one key. A provider may publish at most 20 keys: the active key, unexpired keys, and expired keys still within their retention or still covering a token they signed (`409` when full; delete keys first). Expired keys that have left the JWKS do not count; this call removes them, as `prune-expired` would, and lists their kids in `pruned`. A key that is already on the provider answers `409`. Importing a private key (`keyMode: \"paste\"`) requires `can_mint_tokens` for API clients, because whoever holds the key can mint tokens with it.",
                    "requestBody" => [
                        "required" => true,
                        "content" => [
                            "application/json" => [
                                "schema" => [
                                    "type" => "object",
                                    "properties" => [
                                        "keyMode" => ["type" => "string", "enum" => ["generate", "paste"], "default" => "generate"],
                                        "alg" => ["type" => "string", "enum" => ["RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "EdDSA"], "default" => "RS256"],
                                        "keyText" => ["type" => "string", "description" => "Private key PEM/Base64 when keyMode='paste'"],
                                        "keyTtl" => ["type" => ["string", "integer"], "example" => "24h", "description" => "Lifetime of this key only (at least 300 seconds); defaults to the provider's key TTL. It does not change the provider's rotation TTL unless `applyTtlToProvider` is true."],
                                        "applyTtlToProvider" => ["type" => "boolean", "default" => false, "description" => "Also make `keyTtl` the provider's key TTL for automatic rotation; a non-zero rotation lead time must stay at least 300 seconds shorter than it"],
                                        "activate" => ["type" => "boolean", "default" => false, "description" => "Immediately promote this new key to `active_kid` (the provider `alg` follows it). `keyTtl` must then exceed a non-zero rotation lead time by at least 300 seconds, or automatic rotation would replace the key right away."],
                                    ],
                                ],
                            ],
                        ],
                    ],
                    "responses" => [
                        "201" => ["description" => "Created key metadata; `pruned` lists the kids of expired keys this call removed"],
                        "400" => ['$ref' => "#/components/responses/BadRequest"],
                        "403" => ['$ref' => "#/components/responses/Forbidden"],
                        "409" => ["description" => "The provider already publishes 20 keys, or this key already exists on it"],
                    ],
                ],
            ],
            "/api/providers/{providerId}/keys/bulk-delete" => [
                "post" => [
                    "tags" => ["Signing Keys (JWKS)"],
                    "summary" => "Delete Several Non-Active Signing Keys",
                    "parameters" => [['$ref' => "#/components/parameters/ProviderIdOrSlug"]],
                    "requestBody" => [
                        "required" => true,
                        "content" => [
                            "application/json" => [
                                "schema" => ["type" => "object", "required" => ["kids"], "properties" => ["kids" => ["type" => "array", "items" => ["type" => "string"]]]],
                            ],
                        ],
                    ],
                    "responses" => [
                        "200" => ["description" => "`deleted` kids and `remaining_count`"],
                        "400" => ["description" => "The list is empty, contains the active key, or would delete every key"],
                    ],
                ],
            ],
            "/api/providers/{providerId}/active-key" => [
                "patch" => [
                    "tags" => ["Signing Keys (JWKS)"],
                    "summary" => "Set Active Signing Key (`active_kid`)",
                    "description" => "Also sets the provider `alg` to the key's algorithm, so automatic rotation keeps it.",
                    "parameters" => [['$ref' => "#/components/parameters/ProviderIdOrSlug"]],
                    "requestBody" => [
                        "required" => true,
                        "content" => [
                            "application/json" => [
                                "schema" => ["type" => "object", "required" => ["kid"], "properties" => ["kid" => ["type" => "string"]]],
                            ],
                        ],
                    ],
                    "responses" => ["200" => ["description" => "Active key updated"]],
                ],
            ],
            "/api/providers/{providerId}/keys/{kid}/public" => [
                "get" => [
                    "tags" => ["Signing Keys (JWKS)"],
                    "summary" => "Export Signing Key Public PEM",
                    "parameters" => [
                        ['$ref' => "#/components/parameters/ProviderIdOrSlug"],
                        ["name" => "kid", "in" => "path", "required" => true, "schema" => ["type" => "string"]],
                    ],
                    "responses" => ["200" => ["description" => "Public key PEM"]],
                ],
            ],
            "/api/providers/{providerId}/keys/{kid}" => [
                "delete" => [
                    "tags" => ["Signing Keys (JWKS)"],
                    "summary" => "Delete Non-Active Signing Key",
                    "parameters" => [
                        ['$ref' => "#/components/parameters/ProviderIdOrSlug"],
                        ["name" => "kid", "in" => "path", "required" => true, "schema" => ["type" => "string"]],
                    ],
                    "responses" => ["200" => ["description" => "Deleted"]],
                ],
            ],
            "/api/providers/{providerId}/keys/prune-expired" => [
                "post" => [
                    "tags" => ["Signing Keys (JWKS)"],
                    "summary" => "Prune Expired Non-Active Keys",
                    "description" => "Deletes the non-active keys that are no longer published in the JWKS: past their expiry plus the provider's retention, and past the expiry of every token they signed.",
                    "parameters" => [['$ref' => "#/components/parameters/ProviderIdOrSlug"]],
                    "responses" => ["200" => ["description" => "Pruned expired keys (`deleted`, `remaining_count`)"]],
                ],
            ],

            // ---------- Directory Users ----------
            "/api/users" => [
                "get" => [
                    "tags" => ["Directory Users & Touch ID"],
                    "summary" => "List Shared Directory Users & Custom Role Schema",
                    "description" => "Requires `user_scope` of `read` or `write` when called by an Admin API Client.",
                    "responses" => [
                        "200" => [
                            "description" => "Directory users and auto-discovered SAML attribute schema",
                            "content" => [
                                "application/json" => [
                                    "schema" => [
                                        "type" => "object",
                                        "properties" => [
                                            "users" => ["type" => "array", "items" => ['$ref' => "#/components/schemas/DirectoryUser"]],
                                            "custom_attribute_schema" => ["type" => "array", "items" => ["type" => "object"]],
                                        ],
                                    ],
                                ],
                            ],
                        ],
                    ],
                ],
                "post" => [
                    "tags" => ["Directory Users & Touch ID"],
                    "summary" => "Create Shared Directory User",
                    "description" => "Requires `user_scope='write'` when called by an Admin API Client. The user's OIDC `subject` is assigned by the directory and never taken from the request. `email_verified` defaults to `true` for users created here.",
                    "requestBody" => [
                        "required" => true,
                        "content" => ["application/json" => ["schema" => ['$ref' => "#/components/schemas/DirectoryUserInput"]]],
                    ],
                    "responses" => ["201" => ["description" => "Created Directory User"]],
                ],
            ],
            "/api/users/{userId}" => [
                "parameters" => [
                    ["name" => "userId", "in" => "path", "required" => true, "schema" => ["type" => "string"]],
                ],
                "get" => [
                    "tags" => ["Directory Users & Touch ID"],
                    "summary" => "Get Directory User",
                    "responses" => ["200" => ["description" => "Directory User details"]],
                ],
                "patch" => [
                    "tags" => ["Directory Users & Touch ID"],
                    "summary" => "Partially Update Directory User",
                    "description" => "Requires `user_scope='write'` when called by an Admin API Client. A changed `email` is marked verified unless `email_verified` is sent; `subject` never changes.",
                    "requestBody" => [
                        "required" => true,
                        "content" => ["application/json" => ["schema" => ['$ref' => "#/components/schemas/DirectoryUserInput"]]],
                    ],
                    "responses" => ["200" => ["description" => "Updated Directory User"]],
                ],
                "put" => [
                    "tags" => ["Directory Users & Touch ID"],
                    "summary" => "Update Directory User",
                    "requestBody" => [
                        "required" => true,
                        "content" => ["application/json" => ["schema" => ['$ref' => "#/components/schemas/DirectoryUserInput"]]],
                    ],
                    "responses" => ["200" => ["description" => "Updated Directory User"]],
                ],
                "delete" => [
                    "tags" => ["Directory Users & Touch ID"],
                    "summary" => "Delete Directory User",
                    "responses" => ["200" => ["description" => "Deleted"]],
                ],
            ],
            "/api/users/{userId}/enrollment-link" => [
                "post" => [
                    "tags" => ["Directory Users & Touch ID"],
                    "summary" => "Generate Single-Use macOS Touch ID Enrollment Link",
                    "parameters" => [
                        ["name" => "userId", "in" => "path", "required" => true, "schema" => ["type" => "string"]],
                    ],
                    "responses" => [
                        "200" => [
                            "description" => "24-hour single-use Touch ID enrollment URL",
                            "content" => [
                                "application/json" => [
                                    "schema" => [
                                        "type" => "object",
                                        "properties" => [
                                            "token" => ["type" => "string"],
                                            "enrollment_url" => ["type" => "string", "format" => "uri"],
                                        ],
                                    ],
                                ],
                            ],
                        ],
                    ],
                ],
            ],
            "/api/users/{userId}/sessions/revoke" => [
                "post" => [
                    "tags" => ["Directory Users & Touch ID"],
                    "summary" => "Sign a Directory User Out Everywhere",
                    "description" => "Ends every SSO session of the user, with all providers of the directory, and revokes the user's OIDC access and refresh tokens (`offline_access` grants included) and unredeemed authorization codes, without suspending or deleting the user. Sessions that applications keep themselves are not affected. Needs a console session (with `X-CSRF-Token`) or an Admin API Client with `user_scope='write'` (`403` otherwise). Audited as `user.sessions_revoked`.",
                    "parameters" => [
                        ["name" => "userId", "in" => "path", "required" => true, "schema" => ["type" => "string"]],
                    ],
                    "responses" => [
                        "200" => [
                            "description" => "The user's sessions, tokens and codes have ended",
                            "content" => [
                                "application/json" => [
                                    "schema" => ["type" => "object", "properties" => ["ok" => ["type" => "boolean", "example" => true]]],
                                ],
                            ],
                        ],
                        "403" => ['$ref' => "#/components/responses/Forbidden"],
                        "404" => ['$ref' => "#/components/responses/NotFound"],
                    ],
                ],
            ],

            // ---------- Audit Logs & Workload JWTs ----------
            "/api/providers/{providerId}/audit-logs" => [
                "get" => [
                    "tags" => ["Audit Logs & Workload JWTs"],
                    "summary" => "List Provider SSO Audit Logs",
                    "description" => "The provider's sign-in and provisioning events: portal sign-ins, OIDC authorizations and code exchanges, SAML assertions, failed passwords and passkeys, group and policy denials, refresh token reuse, logouts, passkey enrollment, and SCIM changes and outbound syncs. Needs read access to the provider (a console session, or an Admin API client whose scope includes it).\n\n" .
                        "Retention per provider: failures anyone can cause without signing in (`password_login_failed`, `touchid_failed`, `unknown_sp_issuer`, and SAML status responses of unknown sessions) keep only the newest 250, and at most 30 of them per client address are recorded every 5 minutes. All other events keep the newest 5000, for at most 180 days. The log of a deleted provider is no longer returned.\n\n" .
                        "Collecting the log (for example into a SIEM): pass `since_id=0` first, then the largest `id` received. With `since_id` the entries come oldest first and only those with a greater `id`, so no entry is skipped; an empty `logs` array means there is nothing new. Ids are shared by all providers, so they have gaps. Poll often enough that retention does not remove entries before they are read. Reading the log is not itself recorded.",
                    "parameters" => [
                        ['$ref' => "#/components/parameters/ProviderIdOrSlug"],
                        ["name" => "limit", "in" => "query", "required" => false, "schema" => ["type" => "integer", "default" => 100, "minimum" => 1, "maximum" => 500]],
                        ["name" => "since_id", "in" => "query", "required" => false, "schema" => ["type" => "integer", "minimum" => 0], "description" => "Return the entries with a greater `id`, oldest first (at most `limit`). Without it, the newest entries come first. Anything but digits is rejected with `400`."],
                    ],
                    "responses" => [
                        "200" => [
                            "description" => "Audit entries: newest first, or oldest first with `since_id`",
                            "content" => [
                                "application/json" => [
                                    "schema" => [
                                        "type" => "object",
                                        "properties" => [
                                            "logs" => ["type" => "array", "items" => ['$ref' => "#/components/schemas/SsoAuditLogEntry"]],
                                        ],
                                    ],
                                ],
                            ],
                        ],
                        "400" => ['$ref' => "#/components/responses/BadRequest"],
                    ],
                ],
            ],
            "/api/token" => [
                "post" => [
                    "tags" => ["Audit Logs & Workload JWTs"],
                    "summary" => "Mint Signed Workload / Machine JWT",
                    "description" => "Issues a signed JWT from the specified provider (`idpId`). Accepts a console session (cookie plus `X-CSRF-Token`) or a provider-scoped Admin API Client with `write` permission on `idpId` and the `can_mint_tokens` capability. The retired per-administrator legacy key (`Authorization: ApiKey <key>`) is accepted only while the operator sets `OIDC_LEGACY_ADMIN_API_KEY=1`, and only while its owner is still an administrator. `extra` cannot set registered claims (`iss`, `aud`, `sub`, `iat`, `nbf`, `exp`, `jti`), end-user authentication and session claims (`nonce`, `auth_time`, `amr`, `acr`, `azp`, `at_hash`, `c_hash`, `s_hash`, `sid`, `cnf`, `act`), or end-user identity and access-token claims (`client_id`, `scope`, `name`, `given_name`, `family_name`, `preferred_username`, `email`, `email_verified`, `phone_number`, `groups`); such names are dropped and listed in `ignored_claims`. So that a workload token cannot pass as one of the provider's own ID or access tokens, which share its issuer and keys, it has the JOSE header `typ` `workload+jwt`, lives at most 24 hours, and `aud` must not be the provider's issuer or the `client_id` of one of its OIDC clients (`400`). The operator can restore the old tokens (`typ` `JWT`, up to 365 days, identity claims, any audience) with `OIDC_LEGACY_WORKLOAD_TOKENS=1`. Every mint is recorded in the administrator audit log.",
                    "security" => [
                        ["BearerToken" => []],
                        ["ApiKeyHeader" => []],
                        ["BasicClientCredentials" => []],
                        ["OAuth2ClientCredentials" => []],
                        ["ConsoleSession" => [], "ConsoleCsrfToken" => []],
                        ["LegacyAdminApiKey" => []],
                    ],
                    "requestBody" => [
                        "required" => true,
                        "content" => ["application/json" => ["schema" => ['$ref' => "#/components/schemas/WorkloadJwtRequest"]]],
                    ],
                    "responses" => [
                        "200" => [
                            "description" => "Signed JWT (`Accept: text/plain` or `application/jwt`, or `?raw=1`, returns the bare token)",
                            "content" => [
                                "application/json" => [
                                    "schema" => [
                                        "type" => "object",
                                        "properties" => [
                                            "token" => ["type" => "string"],
                                            "iat" => ["type" => "integer"],
                                            "exp" => ["type" => "integer"],
                                            "ignored_claims" => ["type" => "array", "items" => ["type" => "string"], "description" => "Present when `extra` contained claim names that were dropped"],
                                        ],
                                    ],
                                ],
                            ],
                        ],
                        "400" => ['$ref' => "#/components/responses/BadRequest"],
                        "401" => ['$ref' => "#/components/responses/Unauthorized"],
                        "403" => ['$ref' => "#/components/responses/Forbidden"],
                    ],
                ],
            ],

            // ---------- Public Federation Endpoints ----------
            "/{idpId}/.well-known/openid-configuration" => [
                "get" => [
                    "tags" => ["Public IdP Protocol Endpoints"],
                    "summary" => "OIDC 1.0 Discovery Document",
                    "security" => [],
                    "parameters" => [['$ref' => "#/components/parameters/IdpIdPath"]],
                    "responses" => ["200" => ["description" => "OpenID Provider Metadata JSON"]],
                ],
            ],
            "/{idpId}/jwks" => [
                "get" => [
                    "tags" => ["Public IdP Protocol Endpoints"],
                    "summary" => "OIDC JSON Web Key Set (JWKS)",
                    "security" => [],
                    "parameters" => [['$ref' => "#/components/parameters/IdpIdPath"]],
                    "responses" => ["200" => ["description" => "Public JWKS"]],
                ],
            ],
            "/{idpId}/saml/metadata" => [
                "get" => [
                    "tags" => ["Public IdP Protocol Endpoints"],
                    "summary" => "Hosted SAML 2.0 Identity Provider Metadata XML",
                    "security" => [],
                    "parameters" => [
                        ['$ref' => "#/components/parameters/IdpIdPath"],
                        ["name" => "download", "in" => "query", "schema" => ["type" => "string", "enum" => ["0", "1"]]],
                        ["name" => "signed", "in" => "query", "schema" => ["type" => "string", "enum" => ["0", "1"]]],
                    ],
                    "responses" => ["200" => ["description" => "SAML 2.0 `md:EntityDescriptor` XML"]],
                ],
            ],
            "/{idpId}/saml/sso" => [
                "get" => [
                    "tags" => ["Public IdP Protocol Endpoints"],
                    "summary" => "SAML 2.0 Single Sign-On (HTTP-Redirect & IdP-Initiated)",
                    "security" => [],
                    "parameters" => [['$ref' => "#/components/parameters/IdpIdPath"]],
                    "responses" => ["200" => ["description" => "SAML Auto-POST or Redirect to Hosted Login"]],
                ],
                "post" => [
                    "tags" => ["Public IdP Protocol Endpoints"],
                    "summary" => "SAML 2.0 Single Sign-On (HTTP-POST Binding)",
                    "security" => [],
                    "parameters" => [['$ref' => "#/components/parameters/IdpIdPath"]],
                    "responses" => ["200" => ["description" => "SAML Auto-POST or Redirect to Hosted Login"]],
                ],
            ],
            "/api/providers/{providerId}/scim" => [
                "get" => [
                    "tags" => ["SCIM 2.0 Provisioning"],
                    "summary" => "Get provider SCIM 2.0 endpoints, inbound tokens, and outbound push connectors",
                    "description" => "API clients need `user_scope` `read` or `write`.",
                    "parameters" => [['$ref' => "#/components/parameters/ProviderIdOrSlug"]],
                    "responses" => [
                        "200" => ["description" => "SCIM 2.0 configuration summary"],
                        "403" => ['$ref' => "#/components/responses/Forbidden"],
                    ],
                ],
            ],
            "/api/providers/{providerId}/scim/tokens" => [
                "get" => [
                    "tags" => ["SCIM 2.0 Provisioning"],
                    "summary" => "List inbound SCIM 2.0 Bearer tokens",
                    "description" => "API clients need `user_scope` `read` or `write`.",
                    "parameters" => [['$ref' => "#/components/parameters/ProviderIdOrSlug"]],
                    "responses" => ["200" => ["description" => "Token list"]],
                ],
                "post" => [
                    "tags" => ["SCIM 2.0 Provisioning"],
                    "summary" => "Issue a new inbound SCIM 2.0 Bearer token",
                    "description" => "A SCIM token reads (and with `permission: write` changes) the owner's whole shared directory, so API clients need provider `write` permission and `user_scope='write'`; a token never gets more access than its creator's `user_scope`.",
                    "parameters" => [['$ref' => "#/components/parameters/ProviderIdOrSlug"]],
                    "requestBody" => [
                        "required" => true,
                        "content" => [
                            "application/json" => [
                                "schema" => [
                                    "type" => "object",
                                    "required" => ["name"],
                                    "properties" => [
                                        "name" => ["type" => "string"],
                                        "permission" => ["type" => "string", "enum" => ["read", "write"], "default" => "read"],
                                        "filter_groups" => ["type" => "array", "items" => ["type" => "string"]],
                                        "expires_in" => ["type" => ["string", "null"], "example" => "90d"],
                                    ],
                                ],
                            ],
                        ],
                    ],
                    "responses" => [
                        "201" => ["description" => "Created SCIM token (returns `bearer_token` once)"],
                        "403" => ['$ref' => "#/components/responses/Forbidden"],
                    ],
                ],
            ],
            "/api/providers/{providerId}/scim/tokens/{tokenId}" => [
                "delete" => [
                    "tags" => ["SCIM 2.0 Provisioning"],
                    "summary" => "Delete an inbound SCIM 2.0 Bearer token",
                    "description" => "API clients need `user_scope='write'`.",
                    "parameters" => [
                        ['$ref' => "#/components/parameters/ProviderIdOrSlug"],
                        ["name" => "tokenId", "in" => "path", "required" => true, "schema" => ["type" => "string", "format" => "uuid"]],
                    ],
                    "responses" => [
                        "200" => ["description" => "Deleted"],
                        "404" => ['$ref' => "#/components/responses/NotFound"],
                    ],
                ],
            ],
            "/api/providers/{providerId}/scim/connectors" => [
                "get" => [
                    "tags" => ["SCIM 2.0 Provisioning"],
                    "summary" => "List outbound SCIM 2.0 push connectors",
                    "description" => "API clients need `user_scope` `read` or `write`.",
                    "parameters" => [['$ref' => "#/components/parameters/ProviderIdOrSlug"]],
                    "responses" => ["200" => ["description" => "Connector list"]],
                ],
                "post" => [
                    "tags" => ["SCIM 2.0 Provisioning"],
                    "summary" => "Create an outbound SCIM 2.0 push connector",
                    "description" => "A connector pushes the owner's directory to another system, so API clients need provider `write` permission and `user_scope='write'`. Connectors with `push_passwords` can only be created from the console, unless the operator sets `OIDC_ALLOW_API_CLIENT_PASSWORD_PUSH=1`. A target host that is not allowed or cannot be resolved gets one generic `400` message.",
                    "parameters" => [['$ref' => "#/components/parameters/ProviderIdOrSlug"]],
                    "requestBody" => [
                        "required" => true,
                        "content" => [
                            "application/json" => [
                                "schema" => ['$ref' => "#/components/schemas/ScimConnectorInput"],
                            ],
                        ],
                    ],
                    "responses" => [
                        "201" => ["description" => "Created connector (returns `agent_token` once for agent connectors)"],
                        "400" => ['$ref' => "#/components/responses/BadRequest"],
                        "403" => ['$ref' => "#/components/responses/Forbidden"],
                    ],
                ],
            ],
            "/api/providers/{providerId}/scim/connectors/{connectorId}" => [
                "parameters" => [
                    ['$ref' => "#/components/parameters/ProviderIdOrSlug"],
                    ["name" => "connectorId", "in" => "path", "required" => true, "schema" => ["type" => "string", "format" => "uuid"]],
                ],
                "get" => [
                    "tags" => ["SCIM 2.0 Provisioning"],
                    "summary" => "Get an outbound SCIM 2.0 push connector",
                    "description" => "API clients need `user_scope` `read` or `write`.",
                    "responses" => [
                        "200" => ["description" => "Connector"],
                        "404" => ['$ref' => "#/components/responses/NotFound"],
                    ],
                ],
                "patch" => [
                    "tags" => ["SCIM 2.0 Provisioning"],
                    "summary" => "Update an outbound SCIM 2.0 push connector",
                    "description" => "API clients need `user_scope='write'`, and cannot change a connector that pushes passwords or enable `push_passwords` (console only, unless `OIDC_ALLOW_API_CLIENT_PASSWORD_PUSH=1`).",
                    "requestBody" => [
                        "required" => true,
                        "content" => ["application/json" => ["schema" => ['$ref' => "#/components/schemas/ScimConnectorInput"]]],
                    ],
                    "responses" => [
                        "200" => ["description" => "Updated connector"],
                        "403" => ['$ref' => "#/components/responses/Forbidden"],
                        "404" => ['$ref' => "#/components/responses/NotFound"],
                    ],
                ],
                "put" => [
                    "tags" => ["SCIM 2.0 Provisioning"],
                    "summary" => "Update an outbound SCIM 2.0 push connector",
                    "description" => "Same rules as PATCH.",
                    "requestBody" => [
                        "required" => true,
                        "content" => ["application/json" => ["schema" => ['$ref' => "#/components/schemas/ScimConnectorInput"]]],
                    ],
                    "responses" => ["200" => ["description" => "Updated connector"]],
                ],
                "delete" => [
                    "tags" => ["SCIM 2.0 Provisioning"],
                    "summary" => "Delete an outbound SCIM 2.0 push connector",
                    "description" => "API clients need `user_scope='write'`.",
                    "responses" => [
                        "200" => ["description" => "Deleted"],
                        "404" => ['$ref' => "#/components/responses/NotFound"],
                    ],
                ],
            ],
            "/api/providers/{providerId}/scim/connectors/{connectorId}/test" => [
                "post" => [
                    "tags" => ["SCIM 2.0 Provisioning"],
                    "summary" => "Test an outbound SCIM 2.0 push connector",
                    "description" => "API clients need `user_scope='write'`.",
                    "parameters" => [
                        ['$ref' => "#/components/parameters/ProviderIdOrSlug"],
                        ["name" => "connectorId", "in" => "path", "required" => true, "schema" => ["type" => "string", "format" => "uuid"]],
                    ],
                    "responses" => ["200" => ["description" => "Connectivity report"]],
                ],
            ],
            "/api/providers/{providerId}/scim/connectors/{connectorId}/sync" => [
                "post" => [
                    "tags" => ["SCIM 2.0 Provisioning"],
                    "summary" => "Trigger outbound SCIM 2.0 push sync of users, groups, and optional passwords",
                    "description" => "API clients need `user_scope='write'`.",
                    "parameters" => [
                        ['$ref' => "#/components/parameters/ProviderIdOrSlug"],
                        ["name" => "connectorId", "in" => "path", "required" => true, "schema" => ["type" => "string", "format" => "uuid"]],
                    ],
                    "responses" => ["200" => ["description" => "Sync report"]],
                ],
            ],
            "/{idpId}/scim/v2/ServiceProviderConfig" => [
                "get" => [
                    "tags" => ["SCIM 2.0 Provisioning"],
                    "summary" => "RFC 7643 SCIM 2.0 ServiceProviderConfig",
                    "description" => "Needs a SCIM token (`idp_scim_...`) or an Admin API Client token that can access this provider and has `user_scope` `read` or `write`, sent as `Authorization: Bearer` or `X-API-Key`.",
                    "security" => [["ScimBearer" => []], ["BearerToken" => []], ["OAuth2ClientCredentials" => []], ["ApiKeyHeader" => []]],
                    "parameters" => [['$ref' => "#/components/parameters/IdpIdPath"]],
                    "responses" => [
                        "200" => ["description" => "SCIM 2.0 ServiceProviderConfig JSON"],
                        "401" => ["description" => "Missing, invalid, expired or revoked credentials (SCIM error response)"],
                        "403" => ["description" => "The Admin API Client token cannot access this provider or has no `user_scope` (SCIM error response)"],
                    ],
                ],
            ],
            "/{idpId}/scim/v2/Users" => [
                "get" => [
                    "tags" => ["SCIM 2.0 Provisioning"],
                    "summary" => "RFC 7644 Query / List SCIM 2.0 Users",
                    "description" => "Needs a SCIM token (`idp_scim_...`) or an Admin API Client token that can access this provider and has `user_scope` `read` or `write`, sent as `Authorization: Bearer` or `X-API-Key`.",
                    "security" => [["ScimBearer" => []], ["BearerToken" => []], ["OAuth2ClientCredentials" => []], ["ApiKeyHeader" => []]],
                    "parameters" => [
                        ['$ref' => "#/components/parameters/IdpIdPath"],
                        ["name" => "filter", "in" => "query", "schema" => ["type" => "string"], "example" => 'userName eq "alice@example.com"'],
                        ["name" => "startIndex", "in" => "query", "schema" => ["type" => "integer", "default" => 1]],
                        ["name" => "count", "in" => "query", "schema" => ["type" => "integer", "default" => 100]],
                    ],
                    "responses" => [
                        "200" => ["description" => "SCIM 2.0 ListResponse of Users"],
                        "401" => ["description" => "Missing, invalid, expired or revoked credentials (SCIM error response)"],
                        "403" => ["description" => "The Admin API Client token cannot access this provider or has no `user_scope` (SCIM error response)"],
                    ],
                ],
                "post" => [
                    "tags" => ["SCIM 2.0 Provisioning"],
                    "summary" => "RFC 7644 Create SCIM 2.0 User",
                    "description" => "Needs a SCIM token with `write` permission, or an Admin API Client token that can access this provider and has `user_scope='write'`, sent as `Authorization: Bearer` or `X-API-Key`.",
                    "security" => [["ScimBearer" => []], ["BearerToken" => []], ["OAuth2ClientCredentials" => []], ["ApiKeyHeader" => []]],
                    "parameters" => [['$ref' => "#/components/parameters/IdpIdPath"]],
                    "responses" => [
                        "201" => ["description" => "Created SCIM User"],
                        "401" => ["description" => "Missing, invalid, expired or revoked credentials (SCIM error response)"],
                        "403" => ["description" => "The SCIM token is read-only, or the Admin API Client token cannot access this provider or lacks `user_scope='write'` (SCIM error response)"],
                    ],
                ],
            ],
            "/{idpId}/scim/v2/Groups" => [
                "get" => [
                    "tags" => ["SCIM 2.0 Provisioning"],
                    "summary" => "RFC 7644 Query / List SCIM 2.0 Groups",
                    "description" => "Needs a SCIM token (`idp_scim_...`) or an Admin API Client token that can access this provider and has `user_scope` `read` or `write`, sent as `Authorization: Bearer` or `X-API-Key`.",
                    "security" => [["ScimBearer" => []], ["BearerToken" => []], ["OAuth2ClientCredentials" => []], ["ApiKeyHeader" => []]],
                    "parameters" => [
                        ['$ref' => "#/components/parameters/IdpIdPath"],
                        ["name" => "filter", "in" => "query", "schema" => ["type" => "string"], "example" => 'displayName eq "Engineering"'],
                        ["name" => "startIndex", "in" => "query", "schema" => ["type" => "integer", "default" => 1]],
                        ["name" => "count", "in" => "query", "schema" => ["type" => "integer", "default" => 100]],
                    ],
                    "responses" => [
                        "200" => ["description" => "SCIM 2.0 ListResponse of Groups"],
                        "401" => ["description" => "Missing, invalid, expired or revoked credentials (SCIM error response)"],
                        "403" => ["description" => "The Admin API Client token cannot access this provider or has no `user_scope` (SCIM error response)"],
                    ],
                ],
                "post" => [
                    "tags" => ["SCIM 2.0 Provisioning"],
                    "summary" => "RFC 7644 Create SCIM 2.0 Group",
                    "description" => "Needs a SCIM token with `write` permission, or an Admin API Client token that can access this provider and has `user_scope='write'`, sent as `Authorization: Bearer` or `X-API-Key`.",
                    "security" => [["ScimBearer" => []], ["BearerToken" => []], ["OAuth2ClientCredentials" => []], ["ApiKeyHeader" => []]],
                    "parameters" => [['$ref' => "#/components/parameters/IdpIdPath"]],
                    "responses" => [
                        "201" => ["description" => "Created SCIM Group"],
                        "401" => ["description" => "Missing, invalid, expired or revoked credentials (SCIM error response)"],
                        "403" => ["description" => "The SCIM token is read-only, or the Admin API Client token cannot access this provider or lacks `user_scope='write'` (SCIM error response)"],
                    ],
                ],
            ],
        ],
        "components" => [
            "securitySchemes" => [
                "BearerToken" => [
                    "type" => "http",
                    "scheme" => "bearer",
                    "bearerFormat" => "idp_adm_... or idp_at_...",
                    "description" => "Pass an Admin API Client token (`idp_adm_...`) or an OAuth2 Client Credentials access token (`idp_at_...`). `Authorization: ApiKey idp_adm_...` is also accepted on `/api/*`, but not by the SCIM 2.0 server.",
                ],
                "ApiKeyHeader" => [
                    "type" => "apiKey",
                    "in" => "header",
                    "name" => "X-API-Key",
                    "description" => "Pass `idp_adm_...` directly in the `X-API-Key` header. The SCIM 2.0 server also accepts a SCIM token (`idp_scim_...`) here.",
                ],
                "BasicClientCredentials" => [
                    "type" => "http",
                    "scheme" => "basic",
                    "description" => "HTTP Basic auth with Admin API Client `client_id` (`iac_...`) as username and `client_secret` (`idp_adm_...`) as password. Not accepted by the SCIM 2.0 server.",
                ],
                "OAuth2ClientCredentials" => [
                    "type" => "oauth2",
                    "description" => "Exchange an Admin API Client `client_id` and `client_secret` at the token URL for a short-lived `idp_at_...` Bearer token.",
                    "flows" => [
                        "clientCredentials" => [
                            "tokenUrl" => $serverUrl . "/api/oauth2/token",
                            "scopes" => new stdClass(),
                        ],
                    ],
                ],
                "ConsoleSession" => [
                    "type" => "apiKey",
                    "in" => "cookie",
                    "name" => $sessionCookie,
                    "description" => "Interactive Admin Console session, created by signing in to the console (`__Host-IDPSESSID` over https, `IDPSESSID` over plain http). Browsers send it automatically on same-origin requests; scripts cannot set it. Requests that change state also need `ConsoleCsrfToken`. Required (and the only accepted credential) for Admin API Client management and the IP allowlist status and blocked-request log. The administrator audit log also accepts Admin API clients with `can_read_admin_audit`.",
                ],
                "ConsoleCsrfToken" => [
                    "type" => "apiKey",
                    "in" => "header",
                    "name" => "X-CSRF-Token",
                    "description" => "CSRF token of the console session (`csrfToken` returned by the console sign-in, and by `/api/me` while signed in; empty when not signed in). Required with `ConsoleSession` on POST, PUT, PATCH and DELETE requests; GET requests need only the cookie. Not used by API clients.",
                ],
                "ScimBearer" => [
                    "type" => "http",
                    "scheme" => "bearer",
                    "bearerFormat" => "idp_scim_...",
                    "description" => "Provider SCIM token (`idp_scim_<id>_<secret>`, issued at `POST /api/providers/{providerId}/scim/tokens`) for the hosted SCIM 2.0 server (`/{idpId}/scim/v2`). Its `permission` (`read` or `write`) and `filter_groups` limit what it can do. Also accepted in `X-API-Key`. Admin API Client tokens work there too when they can access the provider and have `user_scope` `read` (`write` for changes).",
                ],
                "LegacyAdminApiKey" => [
                    "type" => "apiKey",
                    "in" => "header",
                    "name" => "Authorization",
                    "description" => "Retired per-administrator legacy API key, sent as `Authorization: ApiKey <key>` (or in `X-API-Key`). Accepted only by `POST /api/token`, only while the operator sets `OIDC_LEGACY_ADMIN_API_KEY=1` (`legacy_admin_api_key` in config.php), and only while its owner is still listed in `users.txt`. The console no longer shows these keys; use an Admin API Client instead.",
                ],
            ],
            "parameters" => [
                "ProviderIdOrSlug" => [
                    "name" => "providerId",
                    "in" => "path",
                    "required" => true,
                    "schema" => ["type" => "string"],
                    "description" => "Provider UUID (`id`) or public `idpId` slug (e.g. `admin-okta_lab`).",
                ],
                "IdpIdPath" => [
                    "name" => "idpId",
                    "in" => "path",
                    "required" => true,
                    "schema" => ["type" => "string"],
                    "description" => "Public Provider `idpId` segment.",
                ],
            ],
            "responses" => [
                "BadRequest" => [
                    "description" => "Validation or input error",
                    "content" => ["application/json" => ["schema" => ['$ref' => "#/components/schemas/ErrorResponse"]]],
                ],
                "Unauthorized" => [
                    "description" => "Missing, invalid, expired, or revoked credentials",
                    "content" => ["application/json" => ["schema" => ['$ref' => "#/components/schemas/ErrorResponse"]]],
                ],
                "Forbidden" => [
                    "description" => "Caller lacks permission for the target provider or resource scope",
                    "content" => ["application/json" => ["schema" => ['$ref' => "#/components/schemas/ErrorResponse"]]],
                ],
                "ConsoleSessionRequired" => [
                    "description" => "Admin API Clients are rejected: this operation needs an interactive Admin Console session",
                    "content" => ["application/json" => ["schema" => ['$ref' => "#/components/schemas/ErrorResponse"]]],
                ],
                "NotFound" => [
                    "description" => "Requested resource not found",
                    "content" => ["application/json" => ["schema" => ['$ref' => "#/components/schemas/ErrorResponse"]]],
                ],
            ],
            "schemas" => [
                "ScimConnectorInput" => [
                    "type" => "object",
                    "required" => ["name"],
                    "properties" => [
                        "name" => ["type" => "string", "example" => "On-Prem ERP"],
                        "delivery_mode" => ["type" => "string", "enum" => ["direct", "agent"], "default" => "direct", "description" => "`direct` pushes over HTTPS from Cloud; `agent` relays via the On-Premises Windows SCIM Proxy Agent (`scim-agent.exe`)."],
                        "scim_base_url" => ["type" => "string", "example" => "https://api.paloaltonetworks.com/scim/v2"],
                        "bearer_token" => ["type" => "string", "writeOnly" => true, "description" => "Token for the target SCIM server (direct mode). Required on create, and again whenever `scim_base_url` (compared after normalization) or `delivery_mode` changes: a stored token is only ever sent to the URL it was saved with. Agent mode stores no token."],
                        "rotate_agent_token" => ["type" => "boolean", "default" => false],
                        "sync_groups" => ["type" => "boolean", "default" => true],
                        "push_passwords" => ["type" => "boolean", "default" => false, "description" => "Optional: include user's password in outbound SCIM User payloads when set. Console sessions only (API clients need the operator setting `OIDC_ALLOW_API_CLIENT_PASSWORD_PUSH=1`). Needs the vault key in the environment variable `OIDC_SCIM_ENCRYPTION_KEY`, unless the operator sets `OIDC_ALLOW_PASSWORD_PUSH_WITH_KEY_FILE=1` (`allow_password_push_with_key_file` in config.php); otherwise enabling it is rejected with `400`. Only passwords set or changed while the owner has a connector with `push_passwords` on are pushed."],
                        "auto_sync" => ["type" => "boolean", "default" => true],
                        "deprovision_action" => ["type" => "string", "enum" => ["deactivate", "delete"], "default" => "deactivate"],
                        "assigned_groups" => ["type" => "array", "items" => ["type" => "string"]],
                        "status" => ["type" => "string", "enum" => ["active", "paused"], "default" => "active"],
                        "reset_remote_mappings" => ["type" => "boolean", "default" => false, "writeOnly" => true, "description" => "Deletes this connector's remote ID mappings in the same transaction; done automatically when the normalized SCIM base URL or the delivery mode changes."],
                    ],
                ],
                "AdminAuditLogEntry" => [
                    "type" => "object",
                    "properties" => [
                        "id" => ["type" => "integer"],
                        "created_at" => ["type" => "string", "format" => "date-time"],
                        "actor_type" => ["type" => "string", "enum" => ["session", "api_client", "legacy_api_key", "anonymous", "system"], "description" => "`system` for alerts the IdP raises itself"],
                        "actor_id" => ["type" => "string", "description" => "Administrator username, or the API client's `client_id` (empty for `system`)"],
                        "actor_name" => ["type" => "string", "description" => "API client name (empty for sessions)"],
                        "source_ip" => ["type" => "string"],
                        "user_agent" => ["type" => "string"],
                        "action" => ["type" => "string", "example" => "token.minted"],
                        "outcome" => ["type" => "string", "example" => "success"],
                        "provider_id" => ["type" => ["string", "null"]],
                        "target" => ["type" => "string", "description" => "Id of the affected object (kid, client_id, user id, ...)"],
                        "details" => ["type" => "object"],
                        "audit_class" => ["type" => "string", "enum" => ["security", "routine", "untrusted"], "description" => "Retention class (see `GET /api/admin-audit-logs`)"],
                    ],
                ],
                "SsoAuditLogEntry" => [
                    "type" => "object",
                    "properties" => [
                        "id" => ["type" => "integer"],
                        "created_at" => ["type" => "string", "format" => "date-time"],
                        "protocol" => ["type" => "string", "example" => "oidc", "description" => "`oidc`, `saml`, `portal`, `webauthn` or `scim`"],
                        "event_type" => ["type" => "string", "example" => "authorize_success", "description" => "For example `portal_login`, `authorize_success`, `token_exchange`, `sso_assertion_issued`, `sso_assertion_failed`, `password_login_failed`, `touchid_failed`, `access_denied_group`, `access_denied_policy`, `refresh_token_reuse`, `refresh_denied`, `sso_logout`, `webauthn_enrolled`, `webauthn_clone_suspected`, `scim_user_created`"],
                        "app_name" => ["type" => "string", "description" => "The OIDC client or SAML application, or the SCIM actor or connector; may be empty"],
                        "username" => ["type" => "string", "description" => "May be empty, for example for failures before a user is known"],
                        "amr" => ["type" => "array", "items" => ["type" => "string"], "description" => "Authentication methods of the sign-in, such as `pwd` or `hwk`"],
                        "status" => ["type" => "string", "enum" => ["success", "error", "failed"], "description" => "`failed` only for `scim_outbound_sync`"],
                        "details" => ["type" => "object", "description" => "Event-specific values, such as `client_id`, `client_ip` or `reason`"],
                    ],
                ],
                "IpAllowlistStatus" => [
                    "type" => "object",
                    "description" => "The IP allowlist as the server applies it",
                    "properties" => [
                        "state" => ["type" => "string", "enum" => ["disabled", "active", "deny_all"], "example" => "active", "description" => "`disabled`: no entry is set and every address is served; `active`: only addresses inside `ranges` are served; `deny_all`: every request is refused, because no entry is usable or because config.php sets `ip_allowlist` but does not load"],
                        "enforcing" => ["type" => "boolean", "description" => "Requests are refused: `state` is not `disabled` and report-only is off"],
                        "report_only" => ["type" => "boolean", "description" => "`ip_allowlist_report_only`: nothing is refused, and the requests that would be are recorded with `enforced: false`"],
                        "source" => ["type" => "string", "enum" => ["none", "env", "config"], "description" => "Where the list is set: the `OIDC_IP_ALLOWLIST` environment variable (it replaces the config.php list) or config.php; `none` when neither applies, always so when `state` is `disabled`, and when config.php sets `ip_allowlist` but does not load"],
                        "config_php" => ["type" => "string", "enum" => ["absent", "loaded", "unreadable", "failed"], "description" => "Whether config.php exists and loads; while it is `unreadable` or `failed`, none of its settings apply"],
                        "ranges" => [
                            "type" => "array",
                            "description" => "The usable entries",
                            "items" => $ipAllowlistRangeItem,
                        ],
                        "problems" => ["type" => "array", "items" => ["type" => "string"], "description" => "Entries that are ignored and why, or why every request is refused"],
                        "warnings" => [
                            "type" => "array",
                            "items" => [
                                "type" => "object",
                                "properties" => [
                                    "code" => ["type" => "string", "example" => "no_ipv6_range", "description" => "One of `config_php_unusable`, `config_problems`, `viewer_not_allowed`, `trusted_proxy_any`, `trusted_proxy_invalid`, `forwarded_for_ignored`, `forwarded_for_missing`, `proxy_address_listed`, `everything_range`, `no_ipv6_range`, `no_ipv4_range`, `report_only`, `htaccess_outdated`, `php_display_errors`, `log_disabled` and `log_unavailable`; more may be added"],
                                    "level" => ["type" => "string", "enum" => ["error", "warning", "info"]],
                                    "message" => ["type" => "string"],
                                ],
                            ],
                        ],
                        "viewer" => [
                            "type" => "object",
                            "description" => "The caller's own request as the allowlist sees it, with the decision the server makes for it",
                            "properties" => [
                                "ip" => ["type" => ["string", "null"], "example" => "203.0.113.7", "description" => "The client address the allowlist checks; `null` when it cannot be determined (`problem`)"],
                                "peer" => ["type" => "string", "example" => "203.0.113.7", "description" => "The address the connection came from (REMOTE_ADDR)"],
                                "via_proxy" => ["type" => "boolean", "description" => "`ip` comes from the X-Forwarded-For header of a trusted proxy"],
                                "problem" => ["type" => ["string", "null"], "enum" => ["unknown_address", "bad_forwarded_for", null], "description" => "Why there is no client address (see `reason` of `BlockedRequestEntry`)"],
                                "decision" => ["type" => "string", "enum" => ["disabled", "allowed", "refused"], "description" => "`refused` in report-only mode: the caller would be refused once report-only is off"],
                                "reason" => ["type" => ["string", "null"], "enum" => [...$ipAllowlistReasons, null], "description" => "Why the caller is, or would be, refused"],
                                "matched" => [
                                    "type" => ["object", "null"],
                                    "description" => "The range that allows the caller",
                                    "properties" => [
                                        "label" => ["type" => "string", "example" => "Office"],
                                        "cidr" => ["type" => "string", "example" => "203.0.113.0/24"],
                                    ],
                                ],
                                "suggested_entry" => ["type" => ["string", "null"], "example" => "203.0.113.7/32", "description" => "An entry that would allow the caller: its IPv4 address as a /32, or the /64 of its IPv6 address; `null` without `ip`"],
                            ],
                        ],
                        "trusted_proxies" => ["type" => "array", "items" => ["type" => "string"], "example" => ["10.0.0.5"], "description" => "The configured `trusted_proxies` entries: X-Forwarded-For is read only from these, and the allowlist ignores entries that cover every address (`/0`)"],
                        "log" => ['$ref' => "#/components/schemas/BlockedRequestsLog"],
                        "console" => [
                            "type" => "object",
                            "description" => "The console allowlist (`console_ip_allowlist` in config.php or `OIDC_CONSOLE_IP_ALLOWLIST`): the console page, sign-in, sign-out and every request answered with a console session (also any `/api` request that presents no Admin API client credential) are limited to these ranges, with the same empty `404` for other addresses (recorded as `console_not_listed`). Requests that present an Admin API client credential are not affected (clients can have their own `allowed_ips`), nor are the public IdP endpoints.",
                            "properties" => [
                                "state" => ["type" => "string", "enum" => ["disabled", "active", "deny_all"], "description" => "`disabled`: the console is served wherever `ip_allowlist` allows; `active`: only to addresses inside `ranges`; `deny_all`: to no address"],
                                "source" => ["type" => "string", "enum" => ["none", "env", "config"]],
                                "ranges" => ["type" => "array", "items" => $ipAllowlistRangeItem],
                                "problems" => ["type" => "array", "items" => ["type" => "string"]],
                                "warnings" => ["type" => "array", "items" => ["type" => "object"], "description" => "Same shape as the top-level `warnings`: the ones about the console ranges and, while `ip_allowlist` is off, about resolving the client address"],
                                "viewer" => [
                                    "type" => "object",
                                    "properties" => [
                                        "decision" => ["type" => "string", "enum" => ["disabled", "allowed", "refused"]],
                                        "reason" => ["type" => ["string", "null"], "enum" => ["console_not_listed", "console_config_error", null]],
                                        "matched" => [
                                            "type" => ["object", "null"],
                                            "properties" => [
                                                "label" => ["type" => "string"],
                                                "cidr" => ["type" => "string"],
                                            ],
                                        ],
                                    ],
                                ],
                            ],
                        ],
                    ],
                ],
                "BlockedRequestsLog" => [
                    "type" => "object",
                    "description" => "The blocked-request log (`blocked_requests.sqlite` in the data directory)",
                    "properties" => [
                        "enabled" => ["type" => "boolean", "description" => "Refused requests are recorded (`ip_allowlist_log`)"],
                        "available" => ["type" => "boolean", "description" => "`false` when the data directory or the file is not writable, or the file cannot be read (details in the PHP error log)"],
                        "file_name" => ["type" => "string", "example" => "blocked_requests.sqlite"],
                        "size_bytes" => ["type" => "integer", "example" => 1048576, "description" => "Size of the file and its write-ahead log"],
                        "max_bytes" => ["type" => "integer", "example" => 33554432, "description" => "Size cap (`ip_allowlist_log_max_mb`): when it is reached, the oldest entries make room"],
                        "retention_days" => ["type" => "integer", "example" => 30, "description" => "Entries whose last request is older are deleted (`ip_allowlist_log_retention_days`)"],
                        "rows" => ["type" => "integer", "example" => 1234, "description" => "Number of entries"],
                        "hits" => ["type" => "integer", "example" => 5678, "description" => "Number of requests the entries count"],
                        "oldest" => ["type" => ["string", "null"], "format" => "date-time", "description" => "First request of the oldest entry; `null` when the log is empty"],
                        "newest" => ["type" => ["string", "null"], "format" => "date-time", "description" => "Last request of the newest entry; `null` when the log is empty"],
                    ],
                ],
                "BlockedRequestEntry" => [
                    "type" => "object",
                    "description" => "The refused requests of one client address (an IPv6 /64), with one reason and report-only state, in one hour",
                    "properties" => [
                        "id" => ["type" => "integer", "example" => 1234],
                        "hour_start" => ["type" => "string", "format" => "date-time", "example" => "2026-11-26T09:00:00Z", "description" => "Start of the hour (UTC)"],
                        "address" => ["type" => "string", "example" => "192.0.2.10", "description" => "Client address of the last request; empty when unknown"],
                        "address_key" => ["type" => "string", "example" => "192.0.2.10", "description" => "What the entry groups by: the IPv4 address, `<network>/64` for IPv6, or `unknown`"],
                        "peer_address" => ["type" => "string", "description" => "The connection's address (REMOTE_ADDR) of the last request when it was not the client: a trusted proxy whose X-Forwarded-For header named the client (or was malformed), or a value that is not an IP address; else empty"],
                        "forwarded_for" => ["type" => "string", "description" => "X-Forwarded-For header of the last request (at most 200 characters) when the client address came from it, or when it was refused as `bad_forwarded_for`; else empty"],
                        "reason" => ["type" => "string", "enum" => $ipAllowlistReasons, "description" => $ipAllowlistReasonText],
                        "enforced" => ["type" => "boolean", "description" => "`false`: report-only, the requests were served"],
                        "hits" => ["type" => "integer", "example" => 812, "description" => "Number of requests"],
                        "first_seen" => ["type" => "string", "format" => "date-time", "example" => "2026-11-26T09:01:12Z"],
                        "last_seen" => ["type" => "string", "format" => "date-time", "example" => "2026-11-26T09:58:40Z"],
                        "first_request" => ["type" => "string", "example" => "GET /", "description" => "Method and path of the first request (never the query string)"],
                        "last_request" => ["type" => "string", "example" => "GET /.env", "description" => "Method and path of the last request"],
                        "host" => ["type" => "string", "example" => "203.0.113.5", "description" => "Host header of the last request"],
                        "user_agent" => ["type" => "string", "example" => "zgrab/0.x", "description" => "User-Agent header of the last request"],
                    ],
                ],
                "AdminTotpSetup" => [
                    "type" => "object",
                    "description" => "A new authenticator app secret (RFC 6238 TOTP with SHA-1, 6 digits and 30-second steps), pending until a code from it confirms it",
                    "properties" => [
                        "secret" => ["type" => "string", "description" => "Base32 secret to type into the authenticator app"],
                        "otpauth_uri" => ["type" => "string", "description" => "`otpauth://totp/...` URI with the same secret, for a QR code"],
                        "expires_in" => ["type" => "integer", "example" => 900, "description" => "Seconds left to confirm it"],
                    ],
                ],
                "AdminTotpStatus" => [
                    "type" => "object",
                    "properties" => [
                        "enrolled" => ["type" => "boolean", "description" => "A confirmed app: every sign-in needs a code"],
                        "pending" => ["type" => "boolean", "description" => "An app is being set up and can still be confirmed"],
                        "confirmed_at" => ["type" => ["string", "null"], "format" => "date-time"],
                    ],
                ],
                "ErrorResponse" => [
                    "type" => "object",
                    "required" => ["error"],
                    "properties" => [
                        "error" => ["type" => "string"],
                    ],
                ],
                "AdminApiClient" => [
                    "type" => "object",
                    "properties" => [
                        "id" => ["type" => "string", "format" => "uuid"],
                        "name" => ["type" => "string", "example" => "Terraform Staging Provisioner"],
                        "description" => ["type" => "string"],
                        "client_id" => ["type" => "string", "example" => "iac_9f8e7d6c5b4a3210"],
                        "secret_preview" => ["type" => "string", "example" => "idp_adm_4f9a2c••••••••"],
                        "provider_scope" => ["type" => "string", "enum" => ["selected", "all"]],
                        "allowed_provider_ids" => ["type" => "array", "items" => ["type" => "string"]],
                        "can_create_providers" => ["type" => "boolean"],
                        "provider_permission" => ["type" => "string", "enum" => ["read", "write"]],
                        "user_scope" => ["type" => "string", "enum" => ["none", "read", "write"]],
                        "can_mint_tokens" => ["type" => "boolean", "description" => "May mint JWTs at `POST /api/token`, import private signing keys, and manage OIDC clients that can use the `client_credentials` grant"],
                        "can_read_admin_audit" => ["type" => "boolean", "description" => "May read its owner's administrator audit log (`GET /api/admin-audit-logs`)"],
                        "allowed_ips" => ["type" => "array", "items" => ["type" => "string"], "example" => ["203.0.113.0/24", "2001:db8::/48"], "description" => "Normalized CIDR blocks this client may authenticate from; empty means any address. See `AdminApiClientCreateRequest.allowed_ips`."],
                        "status" => ["type" => "string", "enum" => ["active", "revoked"]],
                        "expires_at" => ["type" => ["string", "null"], "format" => "date-time"],
                        "is_expired" => ["type" => "boolean"],
                        "created_at" => ["type" => "string", "format" => "date-time"],
                        "last_used_at" => ["type" => ["string", "null"], "format" => "date-time"],
                        "last_used_ip" => ["type" => ["string", "null"]],
                    ],
                ],
                "AdminApiClientWithSecret" => [
                    "allOf" => [
                        ['$ref' => "#/components/schemas/AdminApiClient"],
                        [
                            "type" => "object",
                            "properties" => [
                                "api_token" => ["type" => "string", "description" => "Plaintext API token (returned only once upon creation or rotation)"],
                                "client_secret" => ["type" => "string", "description" => "Alias of `api_token` for OAuth2 / HTTP Basic clients"],
                            ],
                        ],
                    ],
                ],
                "AdminApiClientCreateRequest" => [
                    "type" => "object",
                    "required" => ["name"],
                    "description" => "Unknown values of the enumerated fields, and boolean fields (`can_create_providers`, `can_mint_tokens`, `can_read_admin_audit`) other than `true`/`false` (or `1`/`0`), are rejected with `400`.",
                    "properties" => [
                        "name" => ["type" => "string", "maxLength" => 120, "example" => "Multi-Provider Config Automation"],
                        "description" => ["type" => "string", "maxLength" => 280, "example" => "Manages staging and QA SAML/OIDC apps"],
                        "provider_scope" => ["type" => "string", "enum" => ["selected", "all"], "default" => "selected"],
                        "allowed_provider_ids" => [
                            "type" => "array",
                            "items" => ["type" => "string"],
                            "description" => "List of 1 or more Provider UUIDs or `idpId` slugs this API client may access when `provider_scope='selected'`.",
                        ],
                        "can_create_providers" => [
                            "type" => "boolean",
                            "default" => false,
                            "description" => "Allow creating new providers (`POST /api/providers`). Newly created providers are automatically appended to `allowed_provider_ids`.",
                        ],
                        "provider_permission" => ["type" => "string", "enum" => ["read", "write"], "default" => "write"],
                        "user_scope" => ["type" => "string", "enum" => ["none", "read", "write"], "default" => "none", "description" => "Access to the shared directory: `/api/users`, `/api/groups`, and SCIM tokens and connectors"],
                        "can_mint_tokens" => ["type" => "boolean", "default" => false, "description" => "Allow minting JWTs at `POST /api/token`, importing private signing keys (`keyMode: \"paste\"`), and creating, changing or rotating the secret of OIDC clients that can use the `client_credentials` grant. Clients created before this capability existed do not have it (unless the operator sets `OIDC_LEGACY_API_CLIENT_TOKEN_MINTING=1`, which lets every client with provider `write` permission do all of this)."],
                        "expires_in" => ["type" => ["string", "null"], "example" => "90d", "description" => "Optional lifetime of at most 365 days (`3600`, `7d`, `30d`, `90d`, `1w`, ...), a future ISO-8601 timestamp, or `never`; anything else is rejected with `400`"],
                        "can_read_admin_audit" => ["type" => "boolean", "default" => false, "description" => "Allow reading the owner's administrator audit log (`GET /api/admin-audit-logs`): every administrative action of the owner's console sessions and API clients, sign-in attempts with the owner's name, source addresses and user agents. Off by default."],
                        "allowed_ips" => [
                            "type" => "array",
                            "items" => ["type" => "string"],
                            "maxItems" => 50,
                            "default" => [],
                            "example" => ["203.0.113.0/24", "198.51.100.7"],
                            "description" => "IPv4 and IPv6 addresses or CIDR blocks this client may authenticate from (also accepted as one string separated by spaces or commas). Stored normalized (`198.51.100.7` becomes `198.51.100.7/32`). Empty (the default) means any address. Checked on every request that presents the client's credential, its access tokens included, and at the client credentials exchange; a request from another address gets the same `401` as an invalid credential and is recorded in the owner's administrator audit log as `admin_client.source_denied`. The client address is REMOTE_ADDR, or the `X-Forwarded-For` client when REMOTE_ADDR is one of the operator's `trusted_proxies`. The operator's site-wide `ip_allowlist` applies first. Host names, wildcards and `a-b` ranges are rejected with `400`.",
                        ],
                    ],
                ],
                "AdminApiClientUpdateRequest" => [
                    "type" => "object",
                    "description" => "Unknown values of the enumerated fields, and boolean fields (`can_create_providers`, `can_mint_tokens`, `can_read_admin_audit`) other than `true`/`false` (or `1`/`0`), are rejected with `400`.",
                    "properties" => [
                        "name" => ["type" => "string", "maxLength" => 120],
                        "description" => ["type" => "string", "maxLength" => 280],
                        "provider_scope" => ["type" => "string", "enum" => ["selected", "all"]],
                        "allowed_provider_ids" => ["type" => "array", "items" => ["type" => "string"]],
                        "can_create_providers" => ["type" => "boolean"],
                        "provider_permission" => ["type" => "string", "enum" => ["read", "write"]],
                        "user_scope" => ["type" => "string", "enum" => ["none", "read", "write"]],
                        "can_mint_tokens" => ["type" => "boolean"],
                        "can_read_admin_audit" => ["type" => "boolean"],
                        "allowed_ips" => ["type" => "array", "items" => ["type" => "string"], "maxItems" => 50, "description" => "Replaces the list; `[]` allows any address. See `AdminApiClientCreateRequest.allowed_ips`."],
                        "status" => ["type" => "string", "enum" => ["active", "revoked"]],
                        "expires_in" => ["type" => ["string", "null"]],
                    ],
                ],
                "Provider" => [
                    "type" => "object",
                    "properties" => [
                        "id" => ["type" => "string", "format" => "uuid"],
                        "friendly" => ["type" => "string", "example" => "okta-lab"],
                        "idpId" => ["type" => "string", "example" => "admin-okta_lab"],
                        "alg" => ["type" => "string", "example" => "RS256", "description" => "Signing algorithm: that of the active key (`active_kid`)"],
                        "default_auth_policy" => ["type" => "string", "enum" => ["flexible", "touchid_only", "mfa"]],
                        "issuer" => ["type" => "string", "format" => "uri"],
                        "discovery" => ["type" => "string", "format" => "uri"],
                        "jwks" => ["type" => "string", "format" => "uri"],
                        "saml_metadata" => ["type" => "string", "format" => "uri"],
                        "saml_metadata_download" => ["type" => "string", "format" => "uri"],
                        "saml_sso" => ["type" => "string", "format" => "uri"],
                        "saml_slo" => ["type" => "string", "format" => "uri"],
                        "scim_base_url" => ["type" => "string", "format" => "uri"],
                        "portal_url" => ["type" => "string", "format" => "uri"],
                        "oidc_app_count" => ["type" => "integer"],
                        "saml_app_count" => ["type" => "integer"],
                        "scim_token_count" => ["type" => "integer"],
                        "scim_connector_count" => ["type" => "integer"],
                        "created_at" => ["type" => ["string", "null"], "format" => "date-time"],
                        "last_issued_at" => ["type" => ["string", "null"], "format" => "date-time"],
                        "active_kid" => ["type" => ["string", "null"]],
                        "key_count" => ["type" => "integer"],
                        "key_ttl_seconds" => ["type" => ["integer", "null"], "description" => "null: the operator default applies (`effective_key_ttl_seconds`)"],
                        "effective_key_ttl_seconds" => ["type" => "integer", "description" => "Key TTL automatic rotation actually uses: the provider's value, else `SIGNING_KEY_TTL`, else one hour"],
                        "expired_key_retention_seconds" => ["type" => ["integer", "null"], "description" => "null: the operator default applies (`effective_expired_key_retention_seconds`)"],
                        "effective_expired_key_retention_seconds" => ["type" => "integer", "description" => "Retention actually applied: the provider's value, else `EXPIRED_KEY_RETENTION`, else one hour"],
                        "key_rotation_lead_time_seconds" => ["type" => ["integer", "null"]],
                    ],
                ],
                "ProviderCreateRequest" => [
                    "type" => "object",
                    "required" => ["friendly"],
                    "properties" => [
                        "friendly" => ["type" => "string", "minLength" => 1, "maxLength" => 64, "example" => "staging-idp", "description" => "Printable text without control characters, invisible formatting marks or repeated spaces. Together with the owner it forms the global provider ID (`idpId`): `<owner>-<name>` with every `-` of the name replaced by `_` (`staging-idp` gives `admin-staging_idp`)."],
                        "default_auth_policy" => ["type" => "string", "enum" => ["flexible", "touchid_only", "mfa"], "default" => "flexible", "description" => "Any other value is rejected with `400`"],
                        "keyMode" => ["type" => "string", "enum" => ["generate", "paste"], "default" => "generate", "description" => "`paste` (import a private key) requires `can_mint_tokens` for API clients"],
                        "alg" => ["type" => "string", "enum" => ["RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "EdDSA"], "default" => "RS256"],
                        "keyText" => ["type" => "string"],
                        "keyTtl" => ["type" => ["string", "integer"], "default" => "1h", "description" => "Signing key TTL: at least 300 seconds, at most 365 days"],
                        "keyRotationLeadTime" => ["type" => ["string", "integer"], "default" => "0s", "description" => "0, or at least 300 seconds shorter than `keyTtl` (automatic rotation generates a new key every TTL minus lead time)"],
                        "expiredKeyRetention" => ["type" => ["string", "integer", "null"], "description" => "How long expired keys stay published; omit to use the operator default (`EXPIRED_KEY_RETENTION`, else one hour)"],
                    ],
                ],
                "ProviderUpdateRequest" => [
                    "type" => "object",
                    "properties" => [
                        "default_auth_policy" => ["type" => "string", "enum" => ["flexible", "touchid_only", "mfa"]],
                        "key_ttl" => ["type" => ["string", "integer"], "example" => "12h", "description" => "At least 300 seconds, and at least 300 seconds longer than a non-zero rotation lead time"],
                        "expired_key_retention" => ["type" => ["string", "integer"], "example" => "30m"],
                        "key_rotation_lead_time" => ["type" => ["string", "integer"], "example" => "10m", "description" => "0, or at least 300 seconds shorter than the key TTL"],
                        "active_kid" => ["type" => "string", "description" => "Also sets the provider `alg` to that key's algorithm"],
                    ],
                ],
                "SamlAttributeMapping" => [
                    "type" => "object",
                    "properties" => [
                        "name" => ["type" => "string", "example" => "email"],
                        "friendly_name" => ["type" => "string", "example" => "Email"],
                        "name_format" => ["type" => "string", "default" => "urn:oasis:names:tc:SAML:2.0:attrname-format:uri"],
                        "required" => ["type" => "boolean", "default" => false],
                        "source" => ["type" => "string", "example" => "user.email"],
                    ],
                ],
                "SamlAcsEndpoint" => [
                    "type" => "object",
                    "properties" => [
                        "index" => ["type" => "integer", "minimum" => 0, "maximum" => 65535],
                        "is_default" => ["type" => "boolean"],
                        "binding" => ["type" => "string", "enum" => ["urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"]],
                        "location" => ["type" => "string", "format" => "uri"],
                    ],
                ],
                "SamlApp" => [
                    "type" => "object",
                    "properties" => [
                        "id" => ["type" => "string", "format" => "uuid"],
                        "provider_id" => ["type" => "string", "format" => "uuid"],
                        "name" => ["type" => "string"],
                        "sp_entity_id" => ["type" => "string"],
                        "acs_url" => ["type" => "string", "format" => "uri"],
                        "acs_endpoints" => ["type" => "array", "items" => ['$ref' => "#/components/schemas/SamlAcsEndpoint"], "description" => "The assertion consumer endpoints actually honored: HTTP-POST only, always including `acs_url`."],
                        "slo_url" => ["type" => "string"],
                        "name_id_format" => ["type" => "string"],
                        "name_id_source" => ["type" => "string", "enum" => ["email", "username", "persistent"]],
                        "persistent_id_scheme" => ["type" => "string", "enum" => ["hmac", "legacy"], "description" => "Stored setting: `hmac` (keyed per provider; default for new apps) or `legacy` (apps saved before keyed identifiers existed). `legacy` takes effect only while the `legacy_saml_persistent_ids` compatibility flag is on."],
                        "persistent_id_scheme_effective" => ["type" => "string", "enum" => ["hmac", "legacy"], "readOnly" => true, "description" => "The derivation assertions use now: `legacy` only for a `legacy` app while `legacy_saml_persistent_ids` is on"],
                        "sign_response" => ["type" => "boolean"],
                        "sign_assertion" => ["type" => "boolean"],
                        "verify_authn_request_sig" => ["type" => "boolean"],
                        "allow_weak_sha1" => ["type" => "boolean"],
                        "encrypt_assertion" => ["type" => "boolean"],
                        "auth_policy" => ["type" => "string", "enum" => ["inherit", "flexible", "touchid_only", "mfa"], "description" => "`inherit` uses the provider's `default_auth_policy`"],
                        "assigned_groups" => ["type" => "array", "items" => ["type" => "string"]],
                        "attribute_mapping" => ["type" => "array", "items" => ['$ref' => "#/components/schemas/SamlAttributeMapping"]],
                    ],
                ],
                "SamlAppInput" => [
                    "type" => "object",
                    "description" => "A second application with the same `sp_entity_id` on the provider is rejected with `400`.",
                    "properties" => [
                        "sp_metadata_xml" => [
                            "type" => "string",
                            "description" => "Optional raw `<md:EntityDescriptor>` SP Metadata XML. On create, the metadata provides every field and sibling fields override it. On update (refresh), only `acs_url`, `acs_endpoints`, `slo_url`, `supported_name_id_formats` and the certificates present in the metadata change; signing, encryption and verification flags, NameID settings, `attribute_mapping` and `name` are kept unless sent. The metadata entityID must match the app unless `sp_entity_id` is sent.",
                        ],
                        "name" => ["type" => "string", "example" => "Palo Alto Strata Cloud Manager"],
                        "sp_entity_id" => ["type" => "string", "example" => "https://sp.example.com/saml/metadata"],
                        "acs_url" => ["type" => "string", "format" => "uri", "example" => "https://sp.example.com/saml/acs"],
                        "acs_endpoints" => ["type" => "array", "items" => ['$ref' => "#/components/schemas/SamlAcsEndpoint"], "description" => "Additional indexed assertion consumer endpoints. Only HTTP-POST endpoints that use https (or loopback, unless `allow_insecure_http_endpoints` is on) are stored; `acs_url` is always included, and a replaced `acs_url` is dropped."],
                        "slo_url" => ["type" => "string"],
                        "name_id_format" => ["type" => "string"],
                        "name_id_source" => ["type" => "string", "enum" => ["email", "username", "persistent"]],
                        "persistent_id_scheme" => ["type" => "string", "enum" => ["hmac", "legacy"], "description" => "Default `hmac` for new apps; an existing app keeps its scheme unless sent. `legacy` is accepted only for an app that already has it, or while the `legacy_saml_persistent_ids` flag is on (otherwise 400)."],
                        "sign_response" => ["type" => "boolean", "default" => true],
                        "sign_assertion" => ["type" => "boolean", "default" => true, "description" => "At least one of `sign_response` and `sign_assertion` must stay true (both false is rejected with `400`)"],
                        "verify_authn_request_sig" => ["type" => "boolean", "default" => false],
                        "allow_weak_sha1" => ["type" => "boolean", "default" => false],
                        "encrypt_assertion" => ["type" => "boolean", "default" => false],
                        "sp_signing_cert_pem" => ["type" => "string"],
                        "sp_encryption_cert_pem" => ["type" => "string"],
                        "auth_policy" => ["type" => "string", "enum" => ["inherit", "flexible", "touchid_only", "mfa"], "default" => "inherit", "description" => "`inherit` uses the provider's `default_auth_policy`"],
                        "assigned_groups" => ["type" => "array", "items" => ["type" => "string"]],
                        "attribute_mapping" => ["type" => "array", "items" => ['$ref' => "#/components/schemas/SamlAttributeMapping"]],
                    ],
                ],
                "OidcClient" => [
                    "type" => "object",
                    "properties" => [
                        "id" => ["type" => "string", "format" => "uuid"],
                        "provider_id" => ["type" => "string", "format" => "uuid"],
                        "name" => ["type" => "string"],
                        "client_id" => ["type" => "string"],
                        "client_secret" => ["type" => "string", "description" => "Present only on creation or explicit rotation"],
                        "client_secret_preview" => ["type" => "string", "description" => "`sec_••••••••` plus the last 4 characters for generated secrets; never derived from the start of a secret"],
                        "is_public" => ["type" => "boolean"],
                        "require_pkce" => ["type" => "boolean"],
                        "grant_types" => [
                            "type" => "array",
                            "items" => ["type" => "string", "enum" => ["authorization_code", "implicit", "refresh_token", "client_credentials"]],
                            "default" => ["authorization_code", "refresh_token"],
                            "description" => "Flows the client may use; enforced at /authorize and /token. `implicit` allows `response_type` `id_token` and `code id_token`; response types with `token` are refused unless the operator sets `OIDC_LEGACY_IMPLICIT_ACCESS_TOKENS=1`. Public clients cannot have `client_credentials`.",
                        ],
                        "auth_policy" => ["type" => "string", "enum" => ["inherit", "flexible", "touchid_only", "mfa"], "description" => "`inherit` uses the provider's `default_auth_policy`"],
                        "login_uri" => ["type" => "string", "format" => "uri", "description" => "Initiate Login URI used by the end-user portal (OIDC Core section 4, third-party-initiated login). Empty means the client is not shown in the portal."],
                        "redirect_uris" => ["type" => "array", "items" => ["type" => "string", "format" => "uri"]],
                        "post_logout_redirect_uris" => ["type" => "array", "items" => ["type" => "string", "format" => "uri"]],
                        "assigned_groups" => ["type" => "array", "items" => ["type" => "string"]],
                        "custom_claims" => ["type" => "object"],
                        "access_token_ttl" => ["type" => "integer"],
                    ],
                ],
                "OidcClientInput" => [
                    "type" => "object",
                    "properties" => [
                        "name" => ["type" => "string", "example" => "Customer Portal Web App"],
                        "client_id" => ["type" => "string", "description" => "Unique per provider; a duplicate answers `409`"],
                        "client_secret" => ["type" => "string", "minLength" => 32, "maxLength" => 4096, "description" => "Create only; omit to have a strong secret generated"],
                        "is_public" => ["type" => "boolean", "default" => false],
                        "require_pkce" => ["type" => "boolean", "default" => true, "description" => "Require a PKCE `code_challenge` on every authorization request that returns a code. Whenever a challenge is sent, `code_challenge_method` must be `S256`: an omitted method means `plain`, which is refused unless the operator sets `OIDC_LEGACY_PKCE_PLAIN=1` (then only for confidential clients without `require_pkce`) or `OIDC_LEGACY_OAUTH_FLOWS=1` (then for every client)."],
                        "grant_types" => [
                            "type" => "array",
                            "items" => ["type" => "string", "enum" => ["authorization_code", "implicit", "refresh_token", "client_credentials"]],
                            "default" => ["authorization_code", "refresh_token"],
                            "description" => "Enforced at /authorize and /token. `implicit` allows `response_type` `id_token` and `code id_token`; response types with `token` are refused unless the operator sets `OIDC_LEGACY_IMPLICIT_ACCESS_TOKENS=1`. Public clients cannot have `client_credentials`.",
                        ],
                        "auth_policy" => ["type" => "string", "enum" => ["inherit", "flexible", "touchid_only", "mfa"], "default" => "inherit", "description" => "`inherit` (the default) uses the provider's `default_auth_policy`; unknown values are rejected with `400`"],
                        "login_uri" => ["type" => "string", "format" => "uri", "description" => "Initiate Login URI used by the end-user portal (OIDC Core section 4, third-party-initiated login); https required except for loopback unless `allow_insecure_http_endpoints` is set; empty means the client is not shown in the portal."],
                        "redirect_uris" => ["type" => "array", "items" => ["type" => "string", "format" => "uri"]],
                        "post_logout_redirect_uris" => ["type" => "array", "items" => ["type" => "string", "format" => "uri"]],
                        "assigned_groups" => ["type" => "array", "items" => ["type" => "string"]],
                        "custom_claims" => ["type" => "object"],
                        "access_token_ttl" => ["type" => ["integer", "string"], "default" => 3600],
                        "rotate_secret" => ["type" => "boolean", "default" => false],
                    ],
                ],
                "DirectoryUser" => [
                    "type" => "object",
                    "properties" => [
                        "id" => ["type" => "string", "format" => "uuid"],
                        "subject" => ["type" => "string", "readOnly" => true, "description" => "Immutable OIDC subject (`sub`); assigned by the directory"],
                        "username" => ["type" => "string"],
                        "email" => ["type" => "string", "format" => "email"],
                        "email_verified" => ["type" => "boolean"],
                        "given_name" => ["type" => "string"],
                        "family_name" => ["type" => "string"],
                        "display_name" => ["type" => "string"],
                        "mobile_phone" => ["type" => "string"],
                        "groups" => ["type" => "array", "items" => ["type" => "string"]],
                        "attributes" => ["type" => "object"],
                        "status" => ["type" => "string", "enum" => ["active", "suspended"]],
                        "has_password" => ["type" => "boolean"],
                        "touchid_count" => ["type" => "integer"],
                    ],
                ],
                "DirectoryUserInput" => [
                    "type" => "object",
                    "properties" => [
                        "username" => ["type" => "string", "example" => "alice"],
                        "email" => ["type" => "string", "format" => "email", "example" => "alice@example.com"],
                        "email_verified" => ["type" => "boolean", "description" => "Defaults to true for users created through this API and for email changes made through it"],
                        "password" => ["type" => "string"],
                        "given_name" => ["type" => "string"],
                        "family_name" => ["type" => "string"],
                        "mobile_phone" => ["type" => "string"],
                        "groups" => ["type" => "array", "items" => ["type" => "string"]],
                        "groups_base" => ["type" => "array", "items" => ["type" => "string"], "description" => "Update only. The group list that `groups` was derived from. Only the groups added or removed relative to it are applied (case-insensitive), and changes made meanwhile by others are kept; without it, `groups` replaces the list."],
                        "attributes" => ["type" => "object"],
                        "attributes_base" => ["type" => "object", "description" => "Update only. The attribute map that `attributes` was derived from. Only the keys changed relative to it are applied; for a list value that someone else changed meanwhile, only the values added or removed are applied. Without it, `attributes` replaces the map."],
                        "status" => ["type" => "string", "enum" => ["active", "suspended"]],
                    ],
                ],
                "WorkloadJwtRequest" => [
                    "type" => "object",
                    "required" => ["idpId", "aud", "sub"],
                    "properties" => [
                        "idpId" => ["type" => "string", "example" => "admin-okta_lab"],
                        "aud" => ["oneOf" => [["type" => "string"], ["type" => "array", "items" => ["type" => "string"]]]],
                        "sub" => ["type" => "string", "example" => "system:serviceaccount:default:deployer"],
                        "ttl" => ["type" => ["string", "integer"], "default" => "3600", "description" => "1 second to 24 hours, as seconds or a duration such as `15m`, `1h` or `24h` (up to 365 days while the operator sets `OIDC_LEGACY_WORKLOAD_TOKENS=1`)"],
                        "extra" => ["type" => "object", "description" => "Additional claims. Registered claims, end-user authentication or session claims (`nonce`, `auth_time`, `amr`, `acr`, `azp`, `at_hash`, `c_hash`, `s_hash`, `sid`, `cnf`, `act`) and end-user identity or access-token claims (`client_id`, `scope`, `name`, `given_name`, `family_name`, `preferred_username`, `email`, `email_verified`, `phone_number`, `groups`) are dropped."],
                        "k8s" => [
                            "type" => "object",
                            "properties" => [
                                "namespace" => ["type" => "string"],
                                "serviceAccount" => ["type" => "string"],
                            ],
                        ],
                    ],
                ],
            ],
        ],
    ];
}

/**
 * The Swagger UI files /api/docs loads, pinned to one exact release; the page CSP allows no
 * other script. "integrity" is the Subresource Integrity value ("sha384-...") of each file:
 * the browser refuses a file that differs from the pinned one. While either value is missing
 * or malformed, neither file is loaded and the page offers only the raw spec
 * (openapi_docs_loaded_assets(), S14-05), unless allow_unverified_cdn_assets restores loading
 * them unchecked.
 * Compute each value from the npm tarball, which npm checks against the registry's
 * dist.integrity, so the CDN is not trusted at that moment. The file is "package/" followed
 * by the URL path after the version:
 *   npm pack swagger-ui-dist@5.17.14
 *   tar -xzOf swagger-ui-dist-5.17.14.tgz package/swagger-ui-bundle.js \
 *     | openssl dgst -sha384 -binary | openssl base64 -A
 * (the same for package/swagger-ui.css) and prefix "sha384-".
 */
function openapi_docs_assets(): array
{
    return [
        "css" => ["src" => "https://unpkg.com/swagger-ui-dist@5.17.14/swagger-ui.css", "integrity" => "sha384-wxLW6kwyHktdDGr6Pv1zgm/VGJh99lfUbzSn6HNHBENZlCN7W602k9VkGdxuFvPn"],
        "js" => ["src" => "https://unpkg.com/swagger-ui-dist@5.17.14/swagger-ui-bundle.js", "integrity" => "sha384-wmyclcVGX/WhUkdkATwhaK1X1JtiNrr2EoYJ+diV3vj4v6OC5yCeSu+yW13SYJep"],
    ];
}

/**
 * The Swagger UI files /api/docs actually loads (S14-05): every file of openapi_docs_assets()
 * when each has a well-formed integrity value (sri_integrity_ok()), otherwise none. A file
 * without one would run whatever the CDN serves on this origin, with the console session of
 * whoever opens the page, and the page is public. allow_unverified_cdn_assets
 * (OIDC_ALLOW_UNVERIFIED_CDN_ASSETS), the console's flag, restores loading them unchecked (an
 * integrity attribute is still sent where a value is set). Both cases are logged at most once
 * an hour (openapi_docs_warn_unchecked()).
 */
function openapi_docs_loaded_assets(): array
{
    $assets = openapi_docs_assets();
    $unchecked = [];
    foreach ($assets as $asset) {
        if (!sri_integrity_ok((string) ($asset["integrity"] ?? ""))) {
            $unchecked[] = (string) $asset["src"];
        }
    }
    if ($unchecked === []) {
        return $assets;
    }
    $loadUnchecked = config_flag("allow_unverified_cdn_assets", "OIDC_ALLOW_UNVERIFIED_CDN_ASSETS");
    openapi_docs_warn_unchecked($unchecked, $loadUnchecked);
    return $loadUnchecked ? $assets : [];
}

/**
 * Logs the /api/docs Swagger UI files that have no usable integrity value (S14-05), at most
 * once an hour (the mtime of a marker file in the data directory, as admin_spa_warn_unchecked()
 * does for the console): /api/docs is public, so a line per request would bury other errors.
 * $loaded tells whether allow_unverified_cdn_assets let them load; each state has its own
 * marker, so turning the flag on is logged at once.
 */
function openapi_docs_warn_unchecked(array $urls, bool $loaded): void
{
    $configDir = $GLOBALS["CONFIG_DIR"] ?? null;
    if (is_string($configDir) && $configDir !== "") {
        $marker = path_join(
            $configDir,
            $loaded ? "api-docs-sri-unchecked.warned" : "api-docs-sri-withheld.warned"
        );
        $last = @filemtime($marker);
        if (is_int($last) && $last > time() - 3600) {
            return;
        }
        @touch($marker);
    }
    $list = implode(", ", $urls);
    error_log(
        $loaded
            ? "API docs: allow_unverified_cdn_assets (OIDC_ALLOW_UNVERIFIED_CDN_ASSETS) is on, so browsers" .
                " load these Swagger UI files without an integrity check: " . $list . ". Add their sha384" .
                " values to openapi_docs_assets() in src/openapi.php."
            : "API docs: the interactive reference at /api/docs is turned off because these Swagger UI" .
                " files have no valid Subresource Integrity value: " . $list . ". Add their sha384 values" .
                " to openapi_docs_assets() in src/openapi.php, or set OIDC_ALLOW_UNVERIFIED_CDN_ASSETS" .
                " (allow_unverified_cdn_assets in config.php) to load them unchecked."
    );
}

/**
 * Content-Security-Policy of /api/docs (S13-06): only the pinned Swagger UI bundle and the
 * page's own inline script (by hash) may run, and requests may go only to this origin and
 * the public base URL's origin (the spec URL, "Try it out" and the token URL). $assets are
 * the files the page loads (openapi_docs_loaded_assets()); null means openapi_docs_assets().
 * The bundle's URL is allowed only when "js" is among them, its stylesheet's only with "css".
 */
function openapi_docs_csp(string $baseUrl, string $inlineScript, ?array $assets = null): string
{
    $assets ??= openapi_docs_assets();
    $connectSrc = "'self'";
    $parts = parse_url($baseUrl);
    if (is_array($parts)) {
        $scheme = strtolower((string) ($parts["scheme"] ?? ""));
        $host = strtolower((string) ($parts["host"] ?? ""));
        if (
            in_array($scheme, ["http", "https"], true) &&
            preg_match('/^(?:[a-z0-9.-]+|\[[0-9a-f:.]+\])$/D', $host) === 1
        ) {
            $connectSrc .= " " . $scheme . "://" . $host .
                (isset($parts["port"]) ? ":" . (int) $parts["port"] : "");
        }
    }
    $scriptSrc = "'sha256-" . base64_encode(hash("sha256", $inlineScript, true)) . "'";
    if (isset($assets["js"]["src"])) {
        $scriptSrc .= " " . (string) $assets["js"]["src"];
    }
    $styleSrc = "'self' 'unsafe-inline'";
    if (isset($assets["css"]["src"])) {
        $styleSrc .= " " . (string) $assets["css"]["src"];
    }
    return implode("; ", [
        "default-src 'none'",
        "script-src " . $scriptSrc,
        "style-src " . $styleSrc . " https://fonts.googleapis.com",
        "font-src https://fonts.gstatic.com data:",
        "img-src 'self' data: blob:",
        "connect-src " . $connectSrc,
        "form-action 'self'",
        "frame-ancestors 'none'",
        "base-uri 'none'",
        "object-src 'none'",
    ]);
}

function render_openapi_docs_ui(string $baseUrl): never
{
    $specUrl = rtrim($baseUrl, "/") . "/api/openapi.json";
    $dlUrl = $specUrl . "?download=1";
    $consoleUrl = rtrim($baseUrl, "/") . "/";
    $escSpecUrl = html_escape($specUrl);
    $escDlUrl = html_escape($dlUrl);
    $escConsoleUrl = html_escape($consoleUrl);
    $specUrlJs = safe_json_for_script($specUrl);

    // Only Swagger UI files with a valid integrity value are loaded (S14-05). Without them the
    // page keeps its header (spec URL, download and console links) and says why the
    // interactive reference is off; its CSP then allows no unpkg URL.
    $assets = openapi_docs_loaded_assets();
    $sriAttr = static function (array $asset): string {
        $integrity = (string) ($asset["integrity"] ?? "");
        return $integrity !== "" ? ' integrity="' . html_escape($integrity) . '"' : "";
    };
    $cssTag = isset($assets["css"])
        ? '<link rel="stylesheet" href="' . html_escape((string) $assets["css"]["src"]) . '" crossorigin="anonymous"' .
            $sriAttr($assets["css"]) . ' />'
        : "";
    $jsTag = isset($assets["js"])
        ? '<script src="' . html_escape((string) $assets["js"]["src"]) . '" crossorigin="anonymous"' .
            $sriAttr($assets["js"]) . '></script>'
        : "";
    $interactive = isset($assets["js"]);
    $notice = $interactive
        ? ""
        : '<p class="docs-notice">The interactive reference is turned off: its Swagger UI files have no ' .
            'valid Subresource Integrity value. Use <strong>Download openapi.json</strong>, or set ' .
            '<code>OIDC_ALLOW_UNVERIFIED_CDN_ASSETS</code> (<code>allow_unverified_cdn_assets</code> in ' .
            'config.php) to load them unchecked.</p>';

    // Credentials entered under "Authorize" stay in this page's memory (S13-06):
    // persistAuthorization is off, and the "authorized" entry earlier versions kept in
    // localStorage is removed. validatorUrl null keeps the spec URL away from
    // validator.swagger.io. Swagger UI is started only when its bundle is loaded. The CSP
    // allows this script by its hash, so the bytes hashed must be exactly the bytes between the
    // script tags (HTML turns CR and CRLF into LF).
    $swaggerInitJs = "";
    if ($interactive) {
        $swaggerInitJs = <<<JS
    window.ui = SwaggerUIBundle({
      url: SPEC_URL,
      dom_id: '#swagger-ui',
      deepLinking: true,
      persistAuthorization: false,
      validatorUrl: null,
      displayRequestDuration: true,
      filter: true
    });

JS;
    }
    $inlineJs = <<<JS

    try { window.localStorage.removeItem('authorized'); } catch (e) {}
    const SPEC_URL = {$specUrlJs};
{$swaggerInitJs}    document.getElementById('btn-copy-spec').onclick = function() {
      const span = this.querySelector('span:last-child');
      navigator.clipboard.writeText(SPEC_URL).then(() => {
        span.textContent = 'Copied!';
        setTimeout(() => { span.textContent = 'Copy Spec URL'; }, 1600);
      });
    };

JS;
    $inlineJs = str_replace(["\r\n", "\r"], "\n", $inlineJs);
    $csp = openapi_docs_csp($baseUrl, $inlineJs, $assets);

    $html = <<<HTML
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>OpenAPI 3.1 Reference — Identity Cloud Management API</title>
  <link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500&family=Plus+Jakarta+Sans:wght@700;800&display=swap" />
  <link rel="stylesheet" href="https://fonts.googleapis.com/icon?family=Material+Icons+Round" />
  {$cssTag}
  <style>
    * { box-sizing: border-box; }
    body { margin: 0; background: #f8fafc; font-family: 'Inter', -apple-system, sans-serif; color: #0f172a; }
    .docs-topbar {
      position: sticky; top: 0; z-index: 100;
      background: rgba(15, 23, 42, 0.94); backdrop-filter: blur(12px);
      border-bottom: 1px solid rgba(148, 163, 184, 0.18);
      padding: 12px 24px; display: flex; align-items: center; justify-content: space-between; gap: 14px; flex-wrap: wrap;
      color: #f8fafc;
    }
    .brand { display: flex; align-items: center; gap: 11px; text-decoration: none; color: inherit; }
    .shield {
      width: 34px; height: 34px; border-radius: 10px;
      background: linear-gradient(135deg, #4f46e5 0%, #7c3aed 55%, #ec4899 100%);
      display: inline-flex; align-items: center; justify-content: center; color: #fff;
    }
    .mi { font-family: 'Material Icons Round'; font-size: 18px; line-height: 1; display: inline-flex; align-items: center; }
    .btn {
      display: inline-flex; align-items: center; gap: 6px; padding: 8px 13px; border-radius: 9px;
      font-size: 13px; font-weight: 600; text-decoration: none; cursor: pointer;
      border: 1px solid rgba(148, 163, 184, 0.28); background: rgba(255, 255, 255, 0.06); color: #f8fafc;
      font-family: inherit;
    }
    .btn:hover { background: rgba(255, 255, 255, 0.14); }
    .btn-primary { background: #4f46e5; border-color: #4f46e5; }
    .btn-primary:hover { background: #4338ca; }
    .swagger-ui .topbar { display: none; }
    .swagger-ui .info .title { font-family: 'Plus Jakarta Sans', 'Inter', sans-serif; font-weight: 800; }
    #swagger-ui { max-width: 1220px; margin: 0 auto; padding: 12px 16px 64px; }
    .docs-notice {
      margin: 32px auto; max-width: 760px; padding: 16px 18px; border-radius: 12px;
      background: #fff7ed; border: 1px solid #fed7aa; color: #7c2d12; font-size: 14px; line-height: 1.55;
    }
    .docs-notice code { font-family: 'JetBrains Mono', monospace; font-size: 12.5px; }
  </style>
</head>
<body>
  <header class="docs-topbar">
    <a class="brand" href="{$escConsoleUrl}">
      <span class="shield"><span class="mi">shield</span></span>
      <div>
        <div style="font-family:'Plus Jakarta Sans',sans-serif;font-weight:800;font-size:15px;">Identity Cloud — OpenAPI 3.1</div>
        <div style="font-size:11.5px;color:#94a3b8;font-family:'JetBrains Mono',monospace;">{$escSpecUrl}</div>
      </div>
    </a>
    <div style="display:flex;gap:8px;flex-wrap:wrap;">
      <button type="button" class="btn" id="btn-copy-spec">
        <span class="mi">content_copy</span><span>Copy Spec URL</span>
      </button>
      <a class="btn" href="{$escDlUrl}" target="_blank">
        <span class="mi">download</span><span>Download openapi.json</span>
      </a>
      <a class="btn btn-primary" href="{$escConsoleUrl}">
        <span class="mi">dashboard</span><span>Admin Console</span>
      </a>
    </div>
  </header>

  <div id="swagger-ui">{$notice}</div>

  {$jsTag}
  <script>{$inlineJs}</script>
</body>
</html>
HTML;

    // html_response() with this page's own CSP in place of the generic HTML policy, which
    // has no script-src.
    http_response_code(200);
    if (!headers_sent()) {
        send_security_headers(true);
        header("Content-Security-Policy: " . $csp);
        header("Content-Type: text/html; charset=utf-8");
        header("Cache-Control: no-store, no-cache, must-revalidate");
        header("Pragma: no-cache");
    }
    echo $html;
    exit();
}
