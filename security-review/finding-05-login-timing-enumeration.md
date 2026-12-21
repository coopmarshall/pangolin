# Finding: Login Endpoint Timing Side-Channel Enables User Enumeration

- **Severity:** Medium
- **Status:** Confirmed — reproduced both in a local dev build and over the network against a
  live production instance (`ee-1.27.2`)
- **Component:** `server/routers/auth/login.ts` (`POST /api/v1/auth/login`)
- **Affects:** Any Pangolin deployment exposing the dashboard/API login endpoint (default)

## Description

The login handler returns the same generic error message ("Username or password is incorrect")
whether the submitted email doesn't exist or exists with a wrong password — so there's no
message-based way to enumerate accounts. However, the two cases take measurably different amounts
of server time to answer, because of where each path returns:

```ts
// server/routers/auth/login.ts (~line 105)
const existingUserRes = await db
    .select()
    .from(users)
    .where(and(eq(users.type, UserType.Internal), eq(users.email, email)));

if (!existingUserRes || !existingUserRes.length) {
    // unknown email: returns immediately, no password hashing done
    ...
    return next(createHttpError(HttpCode.UNAUTHORIZED, "Username or password is incorrect"));
}

const existingUser = existingUserRes[0];

// known email: always runs an Argon2id verify before responding
const validPassword = await verifyPassword(password, existingUser.passwordHash!);
if (!validPassword) {
    ...
    return next(createHttpError(HttpCode.UNAUTHORIZED, "Username or password is incorrect"));
}
```

`verifyPassword` (`server/auth/password.ts`) runs Argon2id with `memoryCost: 19456, timeCost: 2,
parallelism: 1` — a deliberately expensive hash, by design, to resist offline cracking. That's the
right call for a *real* password check, but it means:

- **Unknown email → fast path.** No hashing, just a DB lookup and an immediate 401.
- **Known email, wrong password → slow path.** Same DB lookup, then a ~tens-of-milliseconds
  Argon2id verify, then the 401.

An attacker who can measure response latency (which is nearly every attacker — this doesn't
require being on the same network, just sending the request and timing the reply) can tell these
two cases apart, and therefore enumerate which email addresses have accounts on the instance,
independent of password guessing. This is useful recon for credential-stuffing campaigns (focus
effort only on confirmed-valid accounts) and for targeted phishing (confirm a specific person has
an account before investing in a pretext).

The per-email/IP rate limit on this endpoint (15 requests / 15 minutes) slows down large-scale
enumeration but doesn't prevent it — timing is binary and reliable enough that a single request
per candidate email is informative; rotating through a list at the rate limit's pace (or across
many source IPs) still enumerates at meaningful scale over time.

## Impact

- Account/email enumeration against an internet-facing login endpoint.
- Lowers the cost of targeted attacks (credential stuffing, phishing, social engineering) by
  letting an attacker pre-filter to confirmed-valid accounts before spending further effort.
- Does **not** by itself allow login, password recovery, or bypass any other control — this is a
  reconnaissance primitive, not an authentication bypass.

## Steps to Reproduce

### Against a local dev build
```bash
# registered account, wrong password, vs. a made-up email — same wording in the response body
time curl -s -o /dev/null -X POST http://localhost:3000/api/v1/auth/login \
  -H "Content-Type: application/json" -H "x-csrf-token: x-csrf-protection" \
  -d '{"email":"real-registered-user@example.com","password":"wrong"}'

time curl -s -o /dev/null -X POST http://localhost:3000/api/v1/auth/login \
  -H "Content-Type: application/json" -H "x-csrf-token: x-csrf-protection" \
  -d '{"email":"definitely-not-registered@example.com","password":"wrong"}'
```
(The `x-csrf-token: x-csrf-protection` header is required in production builds or the request is
rejected by CSRF middleware before it ever reaches this code — that rejection is itself near-instant
and would otherwise mask the timing difference you're trying to measure.)

### Against a live instance, with clean measurement

Single `time curl` invocations are noisy (each opens a fresh TCP+TLS connection, and that setup
jitter is often larger than the signal you're measuring). For a reliable measurement, chain several
requests over one reused HTTPS connection with `curl --next`, and compare the mean of ~7+ samples
per case (discarding the first as connection warm-up):

```bash
curl -s -o /dev/null -w 'real %{time_total}\n' \
  -H "Content-Type: application/json" -H "x-csrf-token: x-csrf-protection" \
  -X POST https://<your-dashboard-domain>/api/v1/auth/login \
  -d '{"email":"<a real registered email>","password":"wrong-pw-1"}' \
  --next -o /dev/null -w 'real %{time_total}\n' \
  -H "Content-Type: application/json" -H "x-csrf-token: x-csrf-protection" \
  -X POST https://<your-dashboard-domain>/api/v1/auth/login \
  -d '{"email":"<same email>","password":"wrong-pw-2"}'
  # ... repeat --next a few more times with different passwords
```
Then repeat the same chain against an email you know doesn't exist on the instance, and compare
the two sets of timings.

**Measured result** (production instance, tag `ee-1.27.2`, 7 samples each after discarding
warm-up):

| | mean | range |
|---|---|---|
| Registered email, wrong password | 90.8 ms | 84.9–103.9 ms |
| Nonexistent email | 38.9 ms | 37.0–42.7 ms |

Zero overlap between the two ranges across 14 total samples — the ~52 ms gap (registered-email
requests take over 2x as long) is large and consistent enough that an attacker doesn't need to
average many samples; a single request is already informative.

## Fix

Make both code paths do equivalent work before responding, so the response time no longer
reveals which branch was taken. The standard approach: when the email isn't found, run a dummy
Argon2id verify against a fixed, precomputed hash (any valid hash string, e.g. hash a constant
placeholder value once at startup) before returning the same error — so the "unknown email" path
pays the same hashing cost as the "wrong password" path.

```ts
// server/auth/password.ts — add alongside verifyPassword/hashPassword
const DUMMY_HASH = await hashPassword("dummy-password-for-constant-time-login");

export async function verifyPasswordConstantTime(password: string, hash: string | null) {
    // Always run the same Argon2id work, whether or not a real hash exists,
    // so "no such user" and "wrong password" take the same time to answer.
    return verifyPassword(password, hash ?? DUMMY_HASH);
}
```

```ts
// server/routers/auth/login.ts
const existingUserRes = await db
    .select()
    .from(users)
    .where(and(eq(users.type, UserType.Internal), eq(users.email, email)));
const existingUser = existingUserRes[0]; // may be undefined

const validPassword = await verifyPasswordConstantTime(
    password,
    existingUser?.passwordHash
);
if (!existingUser || !validPassword) {
    if (config.getRawConfig().app.log_failed_attempts) {
        logger.info(
            `Username or password incorrect. Email: ${email}. IP: ${req.ip}.`
        );
    }

    if (resourceId && orgId) {
        logAccessAudit({
            orgId: orgId,
            resourceId: resourceId,
            action: false,
            type: "login",
            userAgent: req.headers["user-agent"],
            requestIp: req.ip
        });
    }

    return next(
        createHttpError(
            HttpCode.UNAUTHORIZED,
            "Username or password is incorrect"
        )
    );
}
```

This keeps the existing identical error message, the failed-attempt log, and the access-audit
call all intact, and doesn't change the rate limiter — the two previously-duplicated branches
(unknown email, wrong password) collapse into one shared block instead of returning separately,
and the early return that used to skip the expensive hash step for unknown emails is gone.

## How to Verify the Fix

Repeat the exact timing comparison above (ideally the reused-connection, multi-sample version)
after deploying the fix. A ready-to-run script that does this with nothing but `bash`, `curl`,
and `awk` is at [`test-login-timing.sh`](./test-login-timing.sh):

```bash
./test-login-timing.sh https://<dashboard-domain> <a-registered-email> [samples]
# e.g.: ./test-login-timing.sh http://localhost:3000 admin@example.com 8
```

It prints the mean/min/max for each case and exits non-zero with "VULNERABLE" if the two ranges
don't overlap, or 0 with "OK" if they do. The fix is confirmed if the mean response times for
"registered email, wrong password" and "nonexistent email" are statistically indistinguishable
(overlapping ranges, no consistent gap across repeated runs) — not just close once, since a
single run can still show noise in either direction; run it a couple of times if the verdict is
borderline.

### Verified

Applied this fix to a worktree of the latest `fosrl/pangolin` code (`origin/main`, past released
tag `1.28.3`, 2026-12-14 — the patch applies cleanly with no conflicts, confirming `login.ts` is
still unchanged upstream) and ran the script before and after, 8 samples each:

| | before (unpatched) | after (patched) |
|---|---|---|
| Registered email, wrong password | mean 64.5 ms, range 24.1–139.6 ms | mean 27.8 ms, range 24.1–40.6 ms |
| Nonexistent email | mean 4.1 ms, range 3.8–4.8 ms | mean 31.3 ms, range 22.5–54.8 ms |
| Ranges overlap? | **no** — `VULNERABLE` | **yes** — `OK` |

(Absolute numbers are local-loopback timings on a dev box, not comparable in magnitude to the
~90ms/~39ms measured over the network against the live production instance earlier — what
matters is the before/after *shape*: a clean gap with zero overlap becomes two overlapping
ranges once the fix is applied, on the same machine, same run methodology, only the patch
toggled.)
