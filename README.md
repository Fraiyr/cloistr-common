# cloistr-common

Shared Go library for Cloistr services.

## Packages

### relayprefs

Relay preference discovery for Cloistr services. Users store their relay preferences as signed Nostr events (kind:30078, d-tag "cloistr-relays"). This package handles discovering those preferences through a configurable query chain.

#### Installation

```bash
go get git.aegis-hq.xyz/coldforge/cloistr-common
```

#### Usage

```go
import "git.aegis-hq.xyz/coldforge/cloistr-common/relayprefs"

// Create client from environment variables. Refuse to start on error:
// it names the missing variable.
client, err := relayprefs.NewClientFromEnv()
if err != nil {
    log.Fatal(err)
}

// Get user's relay preferences
prefs, err := client.GetRelayPrefs(ctx, userPubkey)
if err != nil {
    return err
}

// Use the relays
for _, url := range prefs.WriteRelays() {
    // Publish to this relay
}
```

#### Configuration

Configure via environment variables:

| Variable | Purpose | Example |
|----------|---------|---------|
| `DISCOVERY_INTERNAL` | Self-hosted discovery URL | `http://my-discovery:8080` |
| `RELAY_LIST` | Comma-separated relays for direct query | `wss://my-relay.com,wss://backup.com` |
| `DISCOVERY_EXTERNAL` | Third-party discovery URL | `https://some-discovery.com` |
| `USE_CLOISTR_FALLBACK` | Use Cloistr services as fallback. **Required**, `true` or `false` | `true` |
| `RELAYPREFS_CLOISTR_DISCOVERY` | Cloistr discovery URL. **Required** when fallback is `true` | `https://discover.cloistr.xyz` |
| `RELAYPREFS_CLOISTR_RELAY` | Cloistr relay URL, also the last-resort default relay. **Required** when fallback is `true` | `wss://relay.cloistr.xyz` |
| `RELAY_PREFS_CACHE_TTL` | Cache duration | `1h` (default) |

Since v0.4.0 there are no built-in Cloistr URLs. An unset required variable makes
`NewClientFromEnv` return an error naming it, so a new environment can no longer
silently talk to production.

#### Query Chain

The library queries sources in this order:

1. Local cache
2. `DISCOVERY_INTERNAL` (if configured)
3. `RELAY_LIST` (if configured) - direct relay queries
4. `DISCOVERY_EXTERNAL` (if configured)
5. `RELAYPREFS_CLOISTR_DISCOVERY` (if `USE_CLOISTR_FALLBACK=true`)
6. `RELAYPREFS_CLOISTR_RELAY` (if `USE_CLOISTR_FALLBACK=true`)

If no `cloistr-relays` event (kind:30078) is found, falls back to NIP-65 (kind:10002), then configured defaults.

#### Self-Hosting

Self-hosters can configure their own infrastructure:

```bash
# Use your own discovery service
export DISCOVERY_INTERNAL=http://my-discovery:8080

# Or query relays directly
export RELAY_LIST=wss://my-relay.com

# Disable Cloistr fallback entirely (USE_CLOISTR_FALLBACK must be set either way)
export USE_CLOISTR_FALLBACK=false
```

A failed read is an error (`relayprefs.ErrReadFailed`), never the defaults, and is not cached. Use your service's own relays until the next call succeeds. Anything but a public key of 64 hex characters is `relayprefs.ErrInvalidPubkey`, and nobody is asked: decode an npub first.

### relayread

Reads stored events from a relay without mistaking a failed read for an empty one. go-nostr's `Relay.QuerySync` returns an empty list and **no error** when the relay answers `CLOSED`, drops the connection or runs out of time.

```go
events, err := relayread.Query(ctx, relay, filter)
if err != nil {
    return err // errors.Is(err, relayread.ErrNoAnswer): do not treat as "none"
}
// len(events) == 0 now means the relay really has none
```

Required before replacing any replaceable or addressable event.

Of a relay's reason for `CLOSED` the error keeps only the known word before the colon (`auth-required`, `restricted`, ...): the rest is a stranger's sentence and can name a person. go-nostr also logs every `NOTICE` word for word, so connect with `nostr.RelayConnect(ctx, url, relayread.Quiet)`, or `nostr.WithRelayOptions(relayread.Quiet)` for a pool.

### platform

Unified access control, quota management, and usage tracking for Cloistr services. Supports both platform mode (shared PostgreSQL) and standalone mode (config-based).

#### Installation

```bash
go get git.aegis-hq.xyz/coldforge/cloistr-common
```

**Important:** In platform mode, you must import a PostgreSQL driver in your service:

```go
import _ "github.com/lib/pq" // or github.com/jackc/pgx/v5/stdlib
```

#### Usage

```go
import "git.aegis-hq.xyz/coldforge/cloistr-common/platform"

// Create client from environment variables
client, err := platform.NewClientFromEnv()
if err != nil {
    log.Fatal(err)
}
defer client.Close()

// Check access
if err := client.RequireAccess(ctx, pubkey); err != nil {
    return err // access denied
}

// Check quota before upload
if err := client.RequireQuota(ctx, pubkey, platform.QuotaTypeStorageBytes, fileSize); err != nil {
    return err // quota exceeded
}

// Record usage after successful operation
client.RecordUsage(ctx, pubkey, platform.QuotaTypeStorageBytes, fileSize)

// Release usage on delete
client.ReleaseUsage(ctx, pubkey, platform.QuotaTypeStorageBytes, fileSize)
```

#### Configuration

Configure via environment variables:

| Variable | Purpose | Mode |
|----------|---------|------|
| `CLOISTR_MODE` | `platform` or `standalone` | Both |
| `SERVICE_ID` | Service identifier (e.g., `blossom`) | Both |
| `DATABASE_URL` | PostgreSQL connection string | Platform |
| `WHITELIST_PUBKEYS` | Comma-separated allowed pubkeys | Standalone |
| `WHITELIST_ALLOW_ALL` | Allow all pubkeys (`true`/`false`) | Standalone |
| `ADMIN_PUBKEYS` | Comma-separated admin pubkeys | Standalone |
| `STORAGE_QUOTA_BYTES` | Per-user storage quota | Standalone |
| `SIGNING_REQUESTS_MAX` | Max signing requests per day | Standalone |

#### Modes

**Platform Mode:** Queries the shared PostgreSQL database for access control and quotas. Requires `DATABASE_URL` and uses the `has_service_access()` and `get_user_quota()` database functions.

**Standalone Mode:** Uses environment variables for configuration. Useful for self-hosted deployments without the full platform infrastructure.

#### Quota Types

| Constant | Description |
|----------|-------------|
| `QuotaTypeStorageBytes` | Storage space in bytes |
| `QuotaTypeSigningRequestsDaily` | Signing requests per day |
| `QuotaTypeEmailStorageBytes` | Email storage in bytes |

### safefetch

Fetch helper with limits, for every address a user or somebody outside has chosen (HTTP and WebSocket). Public addresses only, checked as the connection is opened and again on each redirect; no proxy; https and wss only; limits on time, size, redirects and ports. Every error reads "could not be reached".

```go
import "git.aegis-hq.xyz/coldforge/cloistr-common/safefetch"

// Once, at startup. Refuse to start on error: it names the setting.
client, err := safefetch.NewFromEnv(safefetch.Config{MaxBytes: 256 << 10})

res, err := client.Get(ctx, address)
if err != nil {
    log.Printf("fetch: %s", safefetch.Detail(err)) // the reason, for the log only
    return err                                     // "could not be reached"
}
defer res.Body.Close()
body, err := io.ReadAll(res.Body) // fails above MaxBytes

// WebSocket, and a relay through go-nostr. Relays use many ports: AnyPort.
conn, err := client.DialWebSocket(ctx, "wss://...")
relay, err := nostr.RelayConnect(ctx, url, nostr.WithHTTPClient(relays.HTTPClient()))
```

| Variable | Purpose | Example |
|----------|---------|---------|
| `SAFEFETCH_DENIED_ADDRS` | The deployment's own public addresses. **Required**; `none` if there are none | `203.0.113.7` |
| `SAFEFETCH_ALLOWED_HOSTS` | Names exempt from the address rules, as `host` or `host:port` | `auth.example.org` |
| `SAFEFETCH_ALLOWED_ADDRS` | Not-public addresses or ranges that may be opened, for a self-hoster's own network | `192.168.1.0/24` |

`SAFEFETCH_DENIED_ADDRS` also refuses the deployment's own public names, since they lead to those addresses. A service that has to open some of them (checking a NIP-05 name on its own domain, its own public relay) lists exactly those hosts in `SAFEFETCH_ALLOWED_HOSTS`, for example `example.org,relay.example.org`. Never list an admin or account host there: anyone who may choose an address can open what is listed.

`MaxBytes` is for one answer or one WebSocket message; go-nostr sets its own message limit (33 MB). `MaxConnBytes` limits everything one WebSocket receives, also under go-nostr: 32 MB unless set. Set it lower for a short query, and negative only for a subscription to a relay you trust that stays open. A crawler of strangers' relays sets it low, never negative.

Do not use it for addresses from the service's own configuration (a database, an in-cluster relay). A refusal is faster than a time-out, so answer in the background or after a fixed time where that difference matters. A service whose network lets it out only through a proxy cannot use it.

### pgdsn

`pgdsn.Value(v)` quotes one value for a Postgres connection string that a service puts together itself. Without it a password with a space is cut, and its rest is read as settings or quoted in an error.

```go
dsn := fmt.Sprintf("host=%s port=%d user=%s password=%s dbname=%s sslmode=%s",
    pgdsn.Value(host), port, pgdsn.Value(user), pgdsn.Value(password), pgdsn.Value(name), pgdsn.Value(sslmode))
```

### logsafe

The one door for a service's log lines, for the rule that a line never holds a secret, a person's name or address, a whole key or a whole request. Standard library only, `logsafe/zapsafe` aside.

```go
import "git.aegis-hq.xyz/coldforge/cloistr-common/logsafe"

level, err := logsafe.Level(os.Getenv("LOG_LEVEL")) // a wrong name is info, and an error to log
slog.SetDefault(slog.New(logsafe.New(os.Stdout, level)))
if err != nil {
	slog.Warn("log level not understood", "error", err)
}
```

- Attributes such as `username`, `email`, `path`, `url`, `body`, `filename` and `cookie` are left out. Name more of your own: `logsafe.New(w, level, "board", "label")`. The same one level down: in maps, structs, lists, groups and JSON.
- An id the service makes itself (`ord_` and 32 characters) is cut like any other, unless its word is named: `logsafe.KeepIDs(logsafe.New(w, level), "ord")`. Never name a session or a key.
- A service that logs with zap: `zapsafe.NewZap(logsafe.New(w, level))` from `logsafe/zapsafe`. Only that package needs zap.
- Every other text, error texts of libraries and foreign servers included, is cleaned: keys and hashes to 8 characters, URLs to their host, tokens, passwords, `name@domain`, what a database quotes back, and what a library quotes because it could not parse it (`parse "...": invalid port "..."`); internet addresses to /24 or /48; cut at 1,000 bytes, errors at 300, a Go stack trace at 8,000.
- Log the **route** (`/lnurlp/:name`) under `route`, and a caller only at a refusal or a limit, as `client_net` or `peer_net`.
- It cannot see a name inside a sentence. Prove the rule with one test that runs your main flows through this handler into a buffer and searches it for every name, address, key and token the test used (example: `internal/api/log_lines_test.go` in cloistr-me).
- It does not cover what bypasses `slog`: a framework's own crash or access printer, and the web server in front.

### errors

Standardized API error types following the potato-grade design format. All error responses include a machine-readable code, human-readable message, and optional retry guidance.

#### Usage

```go
import "git.aegis-hq.xyz/coldforge/cloistr-common/errors"

// Use pre-built errors
if !hasAccess {
    errors.ErrAccessDenied.WriteResponse(w)
    return
}

// Create custom errors with debug info
err := errors.BadRequest(errors.CodeInvalidInput, "invalid pubkey format").
    WithDebug("pubkey", pubkey)
err.WriteResponse(w)

// Rate limiting with retry guidance
err := errors.TooManyRequests(errors.CodeRateLimitExceeded, "rate limit exceeded", 60)
err.WriteResponse(w)
```

#### Response Format

```json
{
  "code": "STORAGE_TIMEOUT",
  "message": "Upload timed out after 30s",
  "retry_after": 60,
  "debug": {"timeout_at": "write_chunk_3"}
}
```

#### Standard Error Codes

- **Auth:** `AUTH_REQUIRED`, `AUTH_INVALID`, `ACCESS_DENIED`, `NOT_ADMIN`
- **Quota:** `QUOTA_EXCEEDED`, `STORAGE_FULL`, `RATE_LIMIT_EXCEEDED`
- **Resource:** `RESOURCE_NOT_FOUND`, `RESOURCE_EXISTS`, `RESOURCE_CONFLICT`
- **Storage:** `STORAGE_TIMEOUT`, `STORAGE_ERROR`, `UPLOAD_FAILED`
- **Validation:** `VALIDATION_FAILED`, `INVALID_INPUT`, `INVALID_PUBKEY`

### crypto

NIP-44/NIP-04 encryption and the `Signer` interface, which hides who holds the
user's key: `LocalSigner` (key in process), `NIP46Signer` (a remote signer, or
"bunker", over NIP-46), or `ClientSideSigner` (the browser does it, NIP-07).

#### NIP46Signer

```go
import "git.aegis-hq.xyz/coldforge/cloistr-common/crypto"

ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
defer cancel()
// clientSK: this service's own NIP-46 client key. Keep it stable across
// restarts; bunkers authorize a client key, and the secret may be single-use.
signer, err := crypto.ConnectNIP46Signer(ctx, clientSK,
    "bunker://<remote-signer-pubkey>?relay=wss://relay.example&secret=<secret>")
if err != nil {
    log.Fatal(err)
}
defer signer.Close()

signer.PublicKey()                    // the user's key, fetched at connect
signer.SignEvent(ctx, &evt)           // checked: right key, right event, valid signature
signer.Encrypt(ctx, crypto.SchemeNIP44, plaintext, recipientPK)
signer.Decrypt(ctx, crypto.SchemeNIP44, ciphertext, senderPK)
```

Only `bunker://` URLs are accepted (not NIP-05 names or `nostrconnect://`). A
bunker that answers with an `auth_url` challenge makes the call fail with that
URL in the error; a backend cannot open it for the user.

Errors about an invalid bunker URL do not quote any part of it. Where the
bunker's own refusal or `auth_url` repeats the secret, as plain text or
percent-encoded, it is replaced with `[redacted]`; other encodings (such as
base64) are not recognized.

### buildinfo

Serves `GET /version.json` with the build a Go service is running, so a deploy
can be proven: `{"commit","ref","pipeline","builtAt"}`, the same shape as
cloistr-space's `scripts/buildVersion.ts`, sent with `Cache-Control: no-store`.
Anything the build did not provide is reported as `unknown`, never guessed.

Three changes per service:

```go
// 1. Mount the handler.
mux.Handle("/version.json", buildinfo.Handler()) // import ".../cloistr-common/buildinfo"
```

```dockerfile
# 2. Dockerfile, in the Go builder stage: accept the CI values and link them in.
#    -require makes the build FAIL when the commit is unknown. Assign LDF first:
#    a failing $(...) inside the go build arguments would not stop the shell.
ARG CI_COMMIT_SHA CI_COMMIT_REF_NAME CI_PIPELINE_ID
RUN LDF=$(go run git.aegis-hq.xyz/coldforge/cloistr-common/buildinfo/ldflags -require) && \
    CGO_ENABLED=0 go build -ldflags "-s -w $LDF" -o /server ./cmd/server
```

```yaml
# 3. .gitlab-ci.yml: the shared kaniko template does not pass CI variables into
#    the image build, so pass them on the build job.
build:
  extends: .kaniko-build
  variables:
    KANIKO_EXTRA_FLAGS: "--build-arg CI_COMMIT_SHA=$CI_COMMIT_SHA --build-arg CI_COMMIT_REF_NAME=$CI_COMMIT_REF_NAME --build-arg CI_PIPELINE_ID=$CI_PIPELINE_ID"
```

Write the `-X` flags by hand only if you must: Go silently ignores `-X` on a
misspelled variable. `buildinfo.Check()` returns an error when the running
binary does not know its commit, for services that also want to refuse to start.

## License

AGPL-3.0
