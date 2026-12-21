# Report: Login endpoint timing side-channel enables user enumeration

Standalone version of finding #5 from the independent review, formatted to match the fields
your `SECURITY.md` asks for, so it can be filed on its own via
[Security Advisories](https://github.com/fosrl/pangolin/security/advisories/new) without the
other findings. Full research notes, extra repro detail, and the fix-verification run are in the
companion doc [`finding-05-login-timing-enumeration.md`](./finding-05-login-timing-enumeration.md).

**CWE-208: Observable Timing Discrepancy**

## Summary

`POST /api/v1/auth/login` always runs an expensive Argon2id password verify when the submitted
email is registered, but returns immediately when it isn't. That difference is measurable over
the network — a registered email with a wrong password consistently takes tens of milliseconds
longer to answer than a nonexistent one, with zero overlap across repeated samples on two
separate instances. An unauthenticated, remote attacker can use this to enumerate which email
addresses have accounts on the instance, independent of password guessing, lowering the cost of
targeted credential-stuffing and phishing against real accounts. A verified fix is included
below and ready to submit as a PR.

## Description and location

`POST /api/v1/auth/login` (`server/routers/auth/login.ts`, ~line 105) returns the same error
message ("Username or password is incorrect") whether the submitted email doesn't exist or exists
with a wrong password, but the two cases take measurably different amounts of server time to
answer, because of where each path returns:

```ts
const existingUserRes = await db
    .select()
    .from(users)
    .where(and(eq(users.type, UserType.Internal), eq(users.email, email)));

if (!existingUserRes || !existingUserRes.length) {
    // unknown email: returns immediately, no password hashing done
    return next(createHttpError(HttpCode.UNAUTHORIZED, "Username or password is incorrect"));
}

const existingUser = existingUserRes[0];

// known email: always runs an Argon2id verify before responding
const validPassword = await verifyPassword(password, existingUser.passwordHash!);
if (!validPassword) {
    return next(createHttpError(HttpCode.UNAUTHORIZED, "Username or password is incorrect"));
}
```

`verifyPassword` (`server/auth/password.ts`) runs Argon2id with `memoryCost: 19456, timeCost: 2,
parallelism: 1` — deliberately expensive, by design, to resist offline cracking. That's correct
for a real password check, but it means:

- **Unknown email → fast path:** just a DB lookup, then an immediate 401.
- **Known email, wrong password → slow path:** same DB lookup, then a Argon2id verify (tens of
  milliseconds), then the 401.

Confirmed present through tag `1.28.3` and current `main` (byte-identical `login.ts` and
`password.ts` across `1.27.2` → `1.28.3` → `main` as of 2026-12-14 — this code path has not
changed).

## Potential impact

An attacker who can measure response latency — which is nearly every attacker; this requires no
special network position, just sending the request and timing the reply — can distinguish the
two cases and enumerate which email addresses have accounts on the instance, independent of
password guessing. This is useful reconnaissance for:

- **Credential stuffing**: focus effort only on confirmed-valid accounts, instead of wasting
  attempts (and triggering lockouts) on nonexistent ones.
- **Targeted phishing**: confirm a specific person has an account before investing in a pretext.

The per-email/IP rate limit on this endpoint (15 requests / 15 minutes) slows large-scale
enumeration but doesn't prevent it — timing is binary and reliable enough that a single request
per candidate email is informative, so an attacker can still enumerate at meaningful scale over
time, rotating through a candidate list at the rate limit's pace (or across source IPs).

This does **not** by itself allow login, password recovery, or bypass of any other control — it's
a reconnaissance primitive, not an authentication bypass.

## Steps to reproduce

Single `time curl` invocations are noisy (each opens a fresh TCP/TLS connection, and that setup
jitter is often larger than the signal being measured). For a reliable measurement, chain several
requests over **one reused connection** with `curl --next`, and compare the mean of 7+ samples
per case, discarding the first as connection warm-up:

```bash
# registered email, wrong password x N, reusing one connection
curl -s -o /dev/null -w 'real %{time_total}\n' \
  -H "Content-Type: application/json" -H "x-csrf-token: x-csrf-protection" \
  -X POST https://<dashboard-domain>/api/v1/auth/login \
  -d '{"email":"<a real registered email>","password":"wrong-pw-1"}' \
  --next -o /dev/null -w 'real %{time_total}\n' \
  -H "Content-Type: application/json" -H "x-csrf-token: x-csrf-protection" \
  -X POST https://<dashboard-domain>/api/v1/auth/login \
  -d '{"email":"<same email>","password":"wrong-pw-2"}'
  # ... repeat --next a few more times with different passwords
```

Then repeat the same chain against an email known not to exist on the instance, and compare the
two sets of timings. (The `x-csrf-token: x-csrf-protection` header is required or the request is
rejected by CSRF middleware before reaching this code, which masks the signal you're measuring.)

A ready-to-run script doing exactly this with nothing but `bash`/`curl`/`awk` is attached:
[`test-login-timing.sh`](./test-login-timing.sh).

```bash
./test-login-timing.sh https://<dashboard-domain> <a-registered-email> [samples]
```

**Measured result** (production instance, tag `ee-1.27.2`, 7 samples each after discarding
warm-up):

| | mean | range |
|---|---|---|
| Registered email, wrong password | 90.8 ms | 84.9–103.9 ms |
| Nonexistent email | 38.9 ms | 37.0–42.7 ms |

Zero overlap across all 14 samples — the ~52 ms gap is large and consistent enough that a single
request is already informative; averaging multiple samples only increases confidence further.

## Potential solution / fix

Make both code paths do equivalent work before responding, so response time no longer reveals
which branch was taken: run a dummy Argon2id verify against a fixed, precomputed hash when the
email isn't found, before returning the same error — so the "unknown email" path pays the same
hashing cost as the "wrong password" path.

```ts
// server/auth/password.ts — add alongside verifyPassword/hashPassword
let dummyHash: Promise<string> | undefined;
function getDummyHash(): Promise<string> {
    if (!dummyHash) {
        dummyHash = hashPassword("dummy-password-for-constant-time-login");
    }
    return dummyHash;
}

export async function verifyPasswordConstantTime(
    password: string,
    hash: string | null | undefined
): Promise<boolean> {
    const validAgainstHash = await verifyPassword(password, hash ?? (await getDummyHash()));
    return hash != null && validAgainstHash;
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

This keeps the existing error message, the failed-attempt log, the access-audit call, and the
rate limiter all unchanged — the two previously-duplicated branches (unknown email, wrong
password) just collapse into one shared block, since both now reach it via the same
`!existingUser || !validPassword` check instead of returning separately. It only removes the
early return that used to skip the expensive hash step for unknown emails.

**Verified**: applied this exact patch to a worktree of the latest upstream code (`origin/main`,
past tag `1.28.3`, 2026-12-14 — applied cleanly with no conflicts) and re-ran the test script
before/after:

| | before (unpatched) | after (patched) |
|---|---|---|
| Registered email, wrong password | mean 64.5 ms, range 24.1–139.6 ms | mean 27.8 ms, range 24.1–40.6 ms |
| Nonexistent email | mean 4.1 ms, range 3.8–4.8 ms | mean 31.3 ms, range 22.5–54.8 ms |
| Ranges overlap? | no — distinguishable | yes — indistinguishable |

Same machine, same methodology, only the patch toggled — the gap closes.

## Status

A fix is already written, isolated to a single commit, and verified against current upstream
(re-tested against `origin/main` past tag `1.28.3` as of 2026-12-14 — see the table above). It
touches only `server/auth/password.ts` and `server/routers/auth/login.ts`, no other files.

Happy to open a pull request once this report is filed — ideally through the "create a temporary
private fork" option this advisory draft offers, so the fix (and the fact that this code path is
exploitable) doesn't become publicly visible on a public fork/PR before a release is out. Will
hold off on any public PR until you'd like it opened that way, or tell us your preferred process.

## Your name/handle and a link for recognition (optional)

_Left blank — fill in if you want credit attributed, or leave as-is to report anonymously._
