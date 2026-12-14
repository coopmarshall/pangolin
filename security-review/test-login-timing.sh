#!/usr/bin/env bash
# Test for the login endpoint timing side-channel (finding #5:
# security-review/finding-05-login-timing-enumeration.md).
#
# Sends N login attempts against a REGISTERED email (wrong password) and N
# against a NONEXISTENT email, all over one reused HTTPS connection per case
# (so per-connection TLS/TCP setup time doesn't drown out the signal), and
# prints the mean/min/max response time for each. If the two ranges don't
# overlap, the response timing reveals whether the email is registered.
#
# Requires only: bash, curl, awk. No jq, no other tooling.
#
# Usage:
#   ./test-login-timing.sh <base-url> <registered-email> [samples] [csrf-header-value]
#
# Example:
#   ./test-login-timing.sh https://dash.example.com admin@example.com 8
#
# <base-url>          e.g. https://dash.example.com or http://localhost:3000
# <registered-email>  an email you know has an account on the instance
# [samples]           requests per case, default 8 (first is discarded as
#                      connection warm-up, so effective sample size is N-1)
# [csrf-header-value] default "x-csrf-protection" (Pangolin's hard-coded CSRF
#                      header value as of the commit this was written
#                      against — pass a different value if that's changed)
#
# This only sends failed login attempts (wrong passwords); it never
# authenticates as anyone. Rate limit on /auth/login is 15 attempts per
# 15 minutes, per email/IP, so keep `samples` well under that per run.

set -euo pipefail

BASE_URL="${1:?usage: $0 <base-url> <registered-email> [samples] [csrf-header-value]}"
REAL_EMAIL="${2:?usage: $0 <base-url> <registered-email> [samples] [csrf-header-value]}"
SAMPLES="${3:-8}"
CSRF_VALUE="${4:-x-csrf-protection}"
FAKE_EMAIL="definitely-not-a-real-account-$RANDOM$RANDOM@example.invalid"
LOGIN_URL="${BASE_URL%/}/api/v1/auth/login"

# Builds one curl invocation with $1 requests chained via --next on a single
# reused connection, each posting $2 as the email with a unique password.
build_curl_args() {
    local n="$1" email="$2"
    local args=()
    for i in $(seq 1 "$n"); do
        if [ "$i" -gt 1 ]; then
            args+=(--next)
        fi
        args+=(
            -s -o /dev/null -m 30
            -w "%{time_total}\n"
            -H "Content-Type: application/json"
            -H "x-csrf-token: ${CSRF_VALUE}"
            -X POST "$LOGIN_URL"
            -d "{\"email\":\"${email}\",\"password\":\"wrong-pw-${i}-$RANDOM\"}"
        )
    done
    printf '%s\n' "${args[@]}"
}

run_case() {
    local label="$1" email="$2"
    echo "--- $label ($email) ---"
    local times
    times=$(build_curl_args "$SAMPLES" "$email" | xargs -d '\n' curl)
    echo "$times" | awk -v label="$label" '
        NR==1 { warmup=$1; next }            # discard first sample (connection warm-up)
        { sum+=$1; n++; if (min=="" || $1<min) min=$1; if ($1>max) max=$1; print "  sample:", $1"s" }
        END {
            if (n==0) { print "  (no samples)"; exit }
            printf "  %s: mean=%.4fs min=%.4fs max=%.4fs (n=%d, warmup sample discarded: %.4fs)\n", \
                label, sum/n, min, max, n, warmup
            print label, sum/n, min, max > "/tmp/login_timing_" label ".stats"
        }
    '
}

echo "Target: $LOGIN_URL"
echo "Registered email under test: $REAL_EMAIL"
echo "Fake email under test:       $FAKE_EMAIL"
echo

run_case real "$REAL_EMAIL"
echo
run_case fake "$FAKE_EMAIL"
echo

# Simple verdict: do the [min,max] ranges overlap?
read -r _ real_mean real_min real_max < /tmp/login_timing_real.stats
read -r _ fake_mean fake_min fake_max < /tmp/login_timing_fake.stats
rm -f /tmp/login_timing_real.stats /tmp/login_timing_fake.stats

overlap=$(awk -v rmin="$real_min" -v rmax="$real_max" -v fmin="$fake_min" -v fmax="$fake_max" \
    'BEGIN { print (rmin <= fmax && fmin <= rmax) ? "yes" : "no" }')

echo "=== Verdict ==="
printf "registered-email mean: %.4fs   fake-email mean: %.4fs   ranges overlap: %s\n" \
    "$real_mean" "$fake_mean" "$overlap"

if [ "$overlap" = "no" ]; then
    echo "VULNERABLE: response timing reliably distinguishes a registered email"
    echo "from a nonexistent one (see finding-05-login-timing-enumeration.md)."
    exit 1
else
    echo "OK: no consistent timing separation between the two cases in this run."
    echo "(Run a couple more times / increase \$SAMPLES if you want more confidence —"
    echo "a single run can still get lucky in either direction.)"
    exit 0
fi
