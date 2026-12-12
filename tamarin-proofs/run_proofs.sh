#!/usr/bin/env bash
set -uo pipefail

IMAGE="${TAMARIN_IMAGE:-vn-mife-tamarin-artifact:1.12.0}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT="$ROOT/proofs"
LOGS="$ROOT/logs"
TIMEOUT="${TAMARIN_TIMEOUT:-180s}"
COMBINED="$LOGS/run_all.log"
overall=0
checked=0

mkdir -p "$OUT" "$LOGS"
: > "$COMBINED"

if ! command -v docker >/dev/null 2>&1; then
    echo "Error: docker was not found on PATH." >&2
    exit 2
fi

log() {
    echo "$*" | tee -a "$COMBINED"
}

run_tamarin() {
    docker run --rm --memory=4g --memory-swap=4g \
        -e MAUDE_LIB=/usr/share/maude \
        -v "$ROOT:/work" -w /work "$IMAGE" \
        timeout --signal=KILL "$TIMEOUT" \
        tamarin-prover "$@"
}

log "Recording proof-environment versions"
if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
    log "Error: Docker image '$IMAGE' not found. Build it with:"
    log "  docker build -t '$IMAGE' ."
    exit 2
fi
docker run --rm -e MAUDE_LIB=/usr/share/maude "$IMAGE" \
    sh -c 'tamarin-prover --version; maude --version; pacman -Q tamarin-prover maude' \
    > "$LOGS/versions.log" 2>&1
log "Image: $(docker image inspect --format '{{.Id}}' "$IMAGE")" >> "$LOGS/versions.log"
log "=== tool versions ==="
cat "$LOGS/versions.log" | tee -a "$COMBINED"

parse() {
    local short="$1" model="$2"
    log "=== $short :: parse/load ==="
    run_tamarin "theories/$model" --parse-only --derivcheck-timeout=60 \
        > "$LOGS/${short}_parse.log" 2>&1
    local rc=$?
    log "parse exit=$rc"
    if [ "$rc" -ne 0 ] || grep -Eq 'WARNING:|wellformedness check failed' "$LOGS/${short}_parse.log"; then
        overall=1
    fi
}

prove() {
    local short="$1" model="$2" lemma="$3"
    shift 3
    local base="${short}_${lemma}"
    local started=$SECONDS
    log "=== $short :: $lemma ==="

    run_tamarin "theories/$model" --derivcheck-timeout=60 \
        "--prove=$lemma" "--output=proofs/$base.spthy" "$@" \
        2>&1 | tee "$LOGS/$base.log" | tee -a "$COMBINED"
    local rc=${PIPESTATUS[0]}
    local elapsed=$((SECONDS - started))
    log "ELAPSED=$elapsed sec EXIT=$rc"
    echo "ELAPSED=$elapsed sec EXIT=$rc" >> "$LOGS/$base.log"

    checked=$((checked + 1))
    if [ "$rc" -ne 0 ]; then
        overall=1
    elif ! grep -Eq "^[[:space:]]*${lemma} .*: verified" "$LOGS/$base.log"; then
        log "ERROR: expected '$lemma: verified' in logs/$base.log"
        overall=1
    elif grep -Eq 'WARNING:|wellformedness check failed' "$LOGS/$base.log"; then
        log "ERROR: unexpected wellformedness warning in logs/$base.log"
        overall=1
    fi
}

started_all=$SECONDS

parse analyst vn_mife_malicious_analyst.spthy
parse aggregator vn_mife_malicious_aggregator.spthy
parse honest vn_mife_honest.spthy

for lemma in Output_Soundness Authority_Unique Digest_Binds_Query No_Double_Accept Stable_Authority_Replay; do
    prove analyst vn_mife_malicious_analyst.spthy "$lemma"
done
for lemma in Output_Soundness Authority_Unique Digest_Binds_Query No_Double_Accept Stable_Authority_Replay; do
    prove aggregator vn_mife_malicious_aggregator.spthy "$lemma"
done
prove honest vn_mife_honest.spthy Verification_Completeness --stop-on-trace=BFS
for lemma in Authority_Unique Digest_Binds_Query No_Double_Accept Stable_Authority_Replay; do
    prove honest vn_mife_honest.spthy "$lemma"
done

elapsed_all=$((SECONDS - started_all))
if [ "$overall" -eq 0 ] && [ "$checked" -eq 15 ]; then
    log "SUCCESS: all $checked lemma runs verified. TOTAL_ELAPSED=$elapsed_all sec EXIT=0"
else
    log "FAILURE: proof run failed after $checked lemma runs. TOTAL_ELAPSED=$elapsed_all sec EXIT=1"
    overall=1
fi
exit "$overall"
