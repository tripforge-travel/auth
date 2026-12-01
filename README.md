# auth

Customer login, tokens and sessions for TripForge (Edge team). Customers log in with email and password and
get a signed bearer token; `gateway` asks auth to verify that token on every public call; logout ends the
session. Java 17, Spring Boot 3.3.5, PostgreSQL (Flyway).

## API

| Endpoint | Request | Response |
|---|---|---|
| `POST /login` | `{"email", "password"}` | `200 {"accessToken", "tokenType":"Bearer", "expiresIn", "expiresAt", "customerId"}`, `401` wrong email/password, `400` invalid body |
| `POST /tokens/verify` | `{"token"}` | `200 {"active":true, "customerId", "sessionId", "expiresAt"}` or `200 {"active":false}` |
| `POST /logout` | `Authorization: Bearer <token>` or `{"token"}` | `204`, `401` token not valid, `400` no token |

Errors are `application/problem+json`.

**Tokens.** A compact JWS, HMAC-SHA256, signed with the `JWT_SIGNING_KEY` secret (its UTF-8 bytes, at
least 32). The claims are:

- `iss` `tripforge-auth`
- `sub` the customer id
- `jti` the session id
- `iat`, `exp` (valid for `auth.jwt.ttl`, default 1h)

A token is active only when the signature, issuer and expiry check out **and** its session row exists, is
not revoked and not expired. That way, logout takes effect at once. auth calls no other service.

## Data (PostgreSQL)

The Flyway migrations are in `src/main/resources/db/migration`.

- `credentials`: `customer_id` (PK), `email` (unique, stored lower-case), `password_hash` (BCrypt),
  `created_at`
- `sessions`: `id` (UUID, PK), `customer_id`, `created_at`, `expires_at`, `revoked_at`. A login inserts a
  row; logout sets `revoked_at`. A scheduled job deletes sessions that ended more than
  `auth.sessions.retention` ago.

**Test data.** On first start, if `credentials` is empty, auth creates `auth.seed.customers` logins:

- customer id: `cust-%06d`
- email: `customer%06d@tripforge.test`
- password: `auth.seed.password` for all of them, hashed once

Inserts use `ON CONFLICT DO NOTHING`, so replicas that start together don't fail. Readiness turns UP only
after loading finishes. The default is 100 customers; perf sets 200,000.

## Configuration

| Property | Env var / secret | Default |
|---|---|---|
| `spring.datasource.url` | `DB_HOST`, `DB_PORT`, `DB_NAME` | `jdbc:postgresql://localhost:5432/auth` |
| `spring.datasource.username` / `password` | secret `DB_USERNAME` / `DB_PASSWORD` (`tripforge/perf/auth/db`) | |
| `auth.jwt.signing-key` | secret `JWT_SIGNING_KEY` (`tripforge/perf/auth/jwt`) | required |
| `auth.jwt.issuer` | | `tripforge-auth` |
| `auth.jwt.ttl` | | `1h` |
| `auth.password.bcrypt-strength` | | `10` |
| `auth.sessions.cleanup-interval` | | `PT1H` |
| `auth.sessions.retention` | | `1d` |
| `auth.seed.enabled` | | `true` |
| `auth.seed.customers` | | `100` (perf: `200000`) |
| `auth.seed.customer-id-format` | | `cust-%06d` |
| `auth.seed.email-format` | | `customer%06d@tripforge.test` |
| `auth.seed.password` | | `tripforge-test` |
| `auth.seed.batch-size` | | `1000` |

Deploy values: `deploy/values.yaml` (common), `deploy/values-perf.yaml` (perf: DB host, secrets, volumes).

## Operations

- Port 8080 for the API and Actuator: `/actuator/health/{liveness,readiness}`, `/actuator/info` (git commit),
  `/actuator/env`, `/actuator/prometheus`. Metrics include HTTP server histograms, JVM and HikariCP.
- JSON logs on stdout (logstash encoder); `trace_id`/`span_id` come from the OpenTelemetry agent's MDC.

## Build

```
mvn -B -ntp verify   # with a JDK 17 as JAVA_HOME; -> target/app.jar
```
