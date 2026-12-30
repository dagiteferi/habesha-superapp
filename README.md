# identity-service

Manages logins, PINs, one-time codes (OTP), trusted devices, sessions, step-up authentication,
staff users/roles, and internal user lookup APIs for the Habesha Superapp.

> **Branching:** Work on `svc/identity-service/dev` (or feature branches targeting it).
> `svc/identity-service/main` is production and changes only by pull request.

> **Security note (Decision D3):** Staff accounts enforce 12+ character passwords and mandatory
> TOTP MFA (`CONFIGURE_TOTP`). Customer 6-digit PINs require a signed Security exception before launch.

## Architecture

Follows clean (hexagonal) architecture enforced by `ArchitectureTest` (ArchUnit):

- `domain/` — pure Java aggregates (`UserAccount`, `OtpChallenge`, `UserDevice`), value objects
  (`PhoneNumber`, `Pin`, `OtpCode`, `DeviceKey`, `EmailAddress`), domain events, and
  `RolePermissionCatalog`. No Spring, JPA, or Jackson imports.
- `application/` — use cases (`OtpService`, `RegistrationService`, `AuthService`,
  `DeviceSessionService`, `AdminAndInternalService`) and ports (`port/out`).
- `adapter/in/web/` — REST controllers, `RequestIdFilter`, `TokenAuthenticationFilter`,
  `GlobalExceptionHandler`.
- `adapter/out/` — PostgreSQL persistence (JPA + JDBC), Keycloak 26 adapter (default) and
  `dev`/`test`-only local adapter, SMS adapters (`fake` and HTTP mock-server), AES-256-GCM/HMAC/PBKDF2
  crypto service, sliding-window rate limiter, and transactional Kafka `OutboxPublisher`.
- `config/` — `IdentityProperties`, `IdentityModeGuard`, `SecurityConfig`.

Contract files live in [api/openapi.yaml](api/openapi.yaml) and `api/events/*.schema.json`.
Keycloak realm exports live in `keycloak/realm-superapp-customers.json` and
`keycloak/realm-superapp-staff.json`.

## Tokens: Keycloak vs Identity-issued

| Token | Signed by | Algorithm | Why |
| --- | --- | --- | --- |
| Customer login/refresh access token (default, staging, prod) | **Keycloak** (`superapp-customers` realm) | RS256 (verified via JWKS) | Standard OIDC issuer, centralized keys/rotation, Argon2id hashing, brute-force protection. |
| Staff login access token | **Keycloak** (`superapp-staff` realm) | RS256 (verified via JWKS) | Separate realm enforcing 12+ char passwords and mandatory TOTP MFA. |
| Refresh token returned to app | **Opaque random token** (SHA-256 hash stored in PostgreSQL; Keycloak refresh token encrypted with AES-256-GCM) | N/A (opaque) | Enables strict single-use rotation, reuse detection revoking the entire family, and `409 REFRESH_IN_FLIGHT` concurrency guard. |
| OTP verification token (`otpToken`) | **Opaque random token** (SHA-256 hash stored in `otp_token`) | N/A (opaque) | Single-use, purpose- and device-bound proof consumed inside the registration or PIN-reset DB transaction. |
| Step-up token (`POST /v1/auth/step-up`) | **Identity service** (`LocalJwtTokenService`) | HS256 (ephemeral in dev/test; `JWT_LOCAL_SIGNING_SECRET` required in prod) | Action-bound token (`typ=step_up`, `amountSantim`, `reference`, `sid`, 120s TTL) that Keycloak does not issue natively. Rejected as a normal access token. |
| USSD short-lived token (`POST /v1/users/pin/verify`) | **Identity service** (`LocalJwtTokenService`) | HS256 | Short-lived (180s) channel-scoped token (`typ=ussd_access`, `channel=ussd`) after internal service-to-service PIN verification. |
| Local login access token (`KEYCLOAK_ENABLED=false`) | **Identity service** (`LocalJwtTokenService`) | HS256 | **Dev/test only.** `IdentityModeGuard` and `LocalJwtTokenService` refuse to start/sign outside explicit `dev`/`test` Spring profiles, and forbid it in `prod`/`production`/`staging`. |

## Keycloak Setup (Least-Privilege Service Accounts)

No master-realm admin username or password is used. Each realm export defines a dedicated
confidential client with `serviceAccountsEnabled: true` and only these `realm-management` roles:

- `realm-management` roles on `identity-service` / `identity-service-staff`:
  - `view-realm`
  - `view-users`
  - `query-users`
  - `manage-users`
- The `realm-admin` role is **not** granted. `KeycloakPhonePinLoginIT` verifies that the customer
  service account receives `403 Forbidden` when calling `/admin/realms/master/users`.
- Service-to-service callers use the `internal-service-client` confidential client in
  `superapp-customers`, whose service account holds the realm role `service` and attribute
  `kind=service` (audience `superapp-api`). `KeycloakSecurityFlowsIT` verifies real RS256 service
  tokens access `/v1/users/**` while customer tokens receive `403 Forbidden`.
- Token verification uses `MultiIssuerJwtDecoder`, routing strictly by exact `iss` claim to both
  `JWKS_URL` (customer realm) and `STAFF_JWKS_URL` (staff realm). Identity-signed HS256 tokens carry
  `kid=identity-internal-hs256`: when Keycloak is enabled, only `typ=ussd_access` is accepted as a
  Bearer token (`step_up` and HS256 `access` tokens are rejected).

## Endpoints

| Group | Endpoints | Access |
| --- | --- | --- |
| Public auth | `POST /v1/auth/otp`, `POST /v1/auth/otp/verify`, `POST /v1/auth/register`, `POST /v1/auth/token`, `POST /v1/auth/refresh`, `POST /v1/auth/pin/reset` | `public` |
| Customer | `POST /v1/auth/step-up`, `POST /v1/auth/logout`, `GET /v1/auth/sessions`, `DELETE /v1/auth/sessions/{id}`, `GET /v1/me`, `GET /v1/me/devices`, `DELETE /v1/me/devices/{id}` | Bearer token (own data only) |
| Internal | `POST /v1/users/lookup`, `GET /v1/users/{userId}/contact`, `GET /v1/users/by-party/{partyId}`, `PUT /v1/users/{userId}/party`, `POST /v1/users/{userId}/status`, `POST /v1/users/pin/verify` | `service` role (mTLS + never routed publicly) |
| Staff | `POST /v1/staff/users`, `PUT /v1/staff/users/{id}/roles` | `perm:USER:CREATE` / `perm:USER:ASSIGN` (self-approval blocked) |
| Ops | `GET /health`, `/health/live`, `/health/ready` | `public` |

## Events Published (Kafka via Transactional Outbox)

Envelope fields: `eventId`, `eventType`, `version`, `occurredAt`, `tenantId`, `correlationId`,
`requestId`, `payload`, `signature` (HMAC-SHA256). Topic: `superapp.<eventType>`. Key: `userId`.

- `user.registered` (v1)
- `user.locked` (v1)
- `session.revoked` (v1)
- `device.changed` (v1)

## Configuration

Copy [.env.example](.env.example) to `.env` for local runs. In production, secrets are injected from
OpenBao (`IDENTITY_ENCRYPTION_KEY`, `IDENTITY_HASH_KEY`, `EVENT_SIGNING_KEY`,
`JWT_LOCAL_SIGNING_SECRET`, `KEYCLOAK_CUSTOMER_CLIENT_SECRET`, `KEYCLOAK_STAFF_CLIENT_SECRET`,
`DB_PASSWORD`).

Keycloak is enabled by default (`KEYCLOAK_ENABLED=true`). To run without Keycloak locally, you must
explicitly activate the `dev` profile (`SPRING_PROFILES_ACTIVE=dev KEYCLOAK_ENABLED=false`).

## Running & Testing

`compose.yaml` starts PostgreSQL, Keycloak 26.4 (with both realm exports), Kafka 4.1, and the mock
SMS server (`docker/mock-sms/server.py`, matching `docs/mocks/sms.md`) together with
`identity-service`.

Requires Java 25, Maven 3.9+, and Docker (for Testcontainers).

```bash
# Run unit tests, ArchUnit rules, PostgreSQL/Kafka integration tests, and live Keycloak 26.4 ITs
mvn -B verify

# Build container image
docker build -t identity-service .

# Start full local stack (PostgreSQL, Keycloak, Kafka, mock SMS server, identity-service)
cp .env.example .env
docker compose up --build
```

## Not Yet Done / External Prerequisites

- **Shared `platform/` library integration** — currently self-contained until `platform/` implements
  token verification, error shapes, event signing, and log masking (T02).
- **Distributed rate limiting** — uses in-memory sliding-window counters inside the service;
  Valkey-backed gateway rate limiting is planned in T04.
- **Real SMS provider** — defaults to `SMS_MODE=http` (`MockServerSmsSenderAdapter`); `fake` SMS is
  blocked outside explicit `dev`/`test` profiles and in `prod`/`staging`.
- **End-to-end staff TOTP login flow** — dual-realm `JwtDecoder` verifies real RS256 staff
  realm tokens; interactive TOTP enrollment/challenge UI test is a follow-up.
- **Step-up via SMS code** — `POST /v1/auth/step-up` currently verifies PIN; adding OTP `code`
  verification tied to a challengeId is a follow-up.
- **Recovery initiation endpoint** — `recovery_request` table is migrated and enforced by
  `POST /v1/auth/pin/reset`; the customer recovery initiation workflow belongs to T15.
- **Production hardening** — mTLS termination, OpenBao secret injection, JSON log masking appender,
  and Security sign-off for Decision D3 (6-digit customer PIN).
- **Asymmetric signing for step-up / USSD tokens** — currently HS256 with `kid=identity-internal-hs256`;
  switching to RS256/EdDSA with a JWKS endpoint lets Wallet/USSD verify without sharing a symmetric secret.
