#!/usr/bin/env bash
# The rate-limiting service, end to end in a kind cluster (docs/05 §2, 06 §4): a ControlPlane
# declaring it has its pods formed by its controller, and DataPlanes of both modes that
# share counts limit across their pods through it.
#
#   kind/ratelimit.sh 1.37          make the cluster, run every check, delete the cluster
#   KEEP=1 kind/ratelimit.sh 1.37   the same, the cluster left for a look
#
# The cluster, the image, the install, the ControlPlane `edge` with its service, its two
# DataPlanes `sync` (Synchronous) and `async` (Asynchronous), and the load from this host
# are kind/ratelimit-setup.sh's, shared with kind/chaos.sh. Counted load, over a limit, is a
# bucket of 20 a second and a burst of 20, sent at about three times its rate for 30 s; what
# each data plane admits is judged as 06 §1 has it, R the rate, T the time, B the burst, P
# the pods: the Synchronous at least R·T less 5% and at most R·T and 5% more and one burst;
# the Asynchronous at least the same, and at most R·T and 5% more and a burst for each pod;
# Local, each pod alone, at least P times what one pod would. Each count is of a limit of
# its own, by path, so that no phase's count carries into the next. Then:
#   - the service declared, its pods are named by the control plane, generation 1, kept in
#     the ControlPlane's status, all three Ready, those not named having joined after, and
#     the ControlPlane programmed;
#     both DataPlanes programmed and served;
#   - each DataPlane limits across its two pods, as one;
#   - the service taken away, its objects are gone and its naming dropped, both DataPlanes
#     say they are served as Local, and each of their pods limits alone;
#   - declared again, its pods are named afresh, generation 1 again, the DataPlanes served
#     again, and each limits across its pods as one again;
#   - the service's pods rolled (its copies changed), load near a limit's rate and within
#     it (two clients, each a request every 100 ms, against 20 a second: some nine tenths of
#     it) to both DataPlanes all through the rollout is answered 200 every time, the naming
#     left as it was; and
#     each still limits as one after.
# Each check says PASS or FAIL; the first FAIL ends the run with status 1. Nothing here
# reads or writes the user's own kubeconfig: every kubectl is given the cluster's.

set -euo pipefail

cd "$(dirname "$0")/.."
. kind/ratelimit-setup.sh

set_up "${1:?usage: kind/ratelimit.sh <Kubernetes version>}"

echo "== the service declared"
# The limits both DataPlanes run: one counted for each phase, by path; `warm`, which each
# phase sends to first, so that its count starts with the data planes' streams to the
# service open; and `steady`, of the counted limit's rate and burst, sent near its rate
# through the service's rollout, so that a count taken twice or carried wrongly shows as a
# refusal.
limits="$(limit warm 1000 1000)
$(limit steady "$RATE" "$BURST")
$(for phase in shared local again rolled; do limit "$phase" "$RATE" "$BURST"; done)"
declared "$limits"

formed
served Served
pass "the service declared is named by its control plane, generation 1, its three pods Ready; its DataPlanes served"
reachable

# Sends both DataPlanes the counted limit of phase $1 at once, over it, each data plane
# judged as `$2` says: "shared" or "local". Warmed first by a few seconds of `warm`.
counted() {
    for plane in sync async; do load "$plane" /warm 2 0.1 5 "$work/warm-$plane" "$work/never"; done
    landed
    for plane in sync async; do
        [ "$(answered 200 "$work/warm-$plane")" -gt 0 ] && [ "$(grep -cvx 200 "$work/warm-$plane" || true)" = 0 ] ||
            fail "DataPlane $plane, warmed for $1: $(sort "$work/warm-$plane" | uniq -c | tr '\n' ' ')"
    done
    for plane in sync async; do
        load "$plane" "/$1" 6 0.1 "$SECONDS_SENT" "$work/$1-$plane" "$work/never"
    done
    landed
    local rt=$((RATE * SECONDS_SENT))
    for plane in sync async; do
        local out="$work/$1-$plane" admitted refused other low high
        admitted=$(answered 200 "$out")
        refused=$(answered 429 "$out")
        other=$(grep -cvxE '200|429' "$out" || true)
        [ "$other" = 0 ] ||
            fail "DataPlane $plane, $1: answers neither 200 nor 429: $(grep -vxE '200|429' "$out" | sort | uniq -c | tr '\n' ' ')"
        [ "$refused" -gt 0 ] || fail "DataPlane $plane, $1: never over its limit, $admitted admitted"
        case "$2/$plane" in
            shared/sync) low=$(awk -v n=$rt 'BEGIN { print n * 0.95 }')
                high=$(awk -v n=$rt -v b=$BURST 'BEGIN { print n * 1.05 + b }') ;;
            shared/async) low=$(awk -v n=$rt 'BEGIN { print n * 0.95 }')
                high=$(awk -v n=$rt -v b=$BURST -v p=$PODS 'BEGIN { print n * 1.05 + p * b }') ;;
            local/*) low=$(awk -v n=$rt -v p=$PODS 'BEGIN { print p * n * 0.95 }')
                high=$(awk -v n=$rt -v b=$BURST -v p=$PODS 'BEGIN { print p * (n * 1.05 + b) }') ;;
        esac
        within "$admitted" "$low" "$high" ||
            fail "DataPlane $plane, $1, admitted $admitted of $((admitted + refused)) in ${SECONDS_SENT} s, not within $low and $high ($2)"
        echo "   $plane: $admitted admitted of $((admitted + refused)), within $low and $high"
    done
}

echo "== each DataPlane limiting across its pods"
counted shared shared
pass "each DataPlane, Synchronous and Asynchronous, limits across its two pods as one"

echo "== the service taken away"
service_objects() {
    k -n edge get serviceaccounts,configmaps,deployments,poddisruptionbudgets,services \
        -l app.kubernetes.io/component=ratelimit,gateway.edgerush.dev/control-plane=edge -o name 2>/dev/null
}
k -n edge patch controlplane edge --type=json -p '[{"op":"remove","path":"/spec/rateLimiting"}]' >/dev/null
until_true '[ -z "$(service_objects)" ]' 90 || fail "the service taken away left $(service_objects | tr '\n' ' ')"
until_true '[ -z "$(k -n edge get controlplane edge -o jsonpath="{.status.rateLimiting.naming}")" ]' 60 ||
    fail "the service taken away, its naming is kept: $(k -n edge get controlplane edge -o jsonpath='{.status.rateLimiting}')"
served ServedAsLocal
pass "the service taken away is gone whole, its naming dropped, both DataPlanes served as Local"
counted local local
pass "with no service, each data-plane pod limits alone"

echo "== the service declared again"
k -n edge patch controlplane edge --type=merge -p '{"spec":{"rateLimiting":{"service":{}}}}' >/dev/null
formed
served Served
pass "the service declared again is named afresh, generation 1, and its DataPlanes served by it again"
counted again shared
pass "each DataPlane limits across its pods as one again"

echo "== the service's pods rolled"
digest() {
    k -n edge get deploy $rl -o jsonpath='{.spec.template.metadata.annotations.gateway\.edgerush\.dev/config-digest}'
}
named_before=$(members)
digest_before=$(digest)
stop="$work/stop"
started=$(date +%s%N)
for plane in sync async; do load "$plane" /steady 2 0.1 600 "$work/steady-$plane" "$stop"; done
sleep 5
k -n edge patch controlplane edge --type=merge -p '{"spec":{"rateLimiting":{"service":{"copies":1}}}}' >/dev/null
until_true '[ -n "$(digest)" ] && [ "$(digest)" != "$digest_before" ]' 60 ||
    fail "the service's copies changed, its pods' template did not: $(digest)"
k -n edge rollout status deploy/$rl --timeout=300s >/dev/null || fail "the service's rollout never ended"
until_true service_ready 120 || fail "the service's pods, rolled, are not all Ready"
sleep 5
touch "$stop"
landed
took=$(awk -v from="$started" -v to="$(date +%s%N)" 'BEGIN { print (to - from) / 1e9 }')
for plane in sync async; do
    out="$work/steady-$plane"
    [ "$(answered 200 "$out")" -gt 0 ] && [ "$(grep -cvx 200 "$out" || true)" = 0 ] ||
        fail "DataPlane $plane, through the service's rollout: $(sort "$out" | uniq -c | tr '\n' ' ')"
    rate=$(awk -v n="$(answered 200 "$out")" -v t="$took" 'BEGIN { printf "%.1f", n / t }')
    # Below four fifths of the limit, a count somewhat too high would refuse nothing.
    within "$rate" "$(awk -v r="$RATE" 'BEGIN { print r * 0.8 }')" "$RATE" ||
        fail "DataPlane $plane was sent $rate a second through the rollout, not near its limit of $RATE"
    echo "   $plane: $(answered 200 "$out") answered 200, every one, $rate a second of $RATE"
done
[ "$(members)" = "$named_before" ] ||
    fail "the service's rollout changed its naming: '$(naming)', members $(members), before $named_before"
pass "load within its limit is answered 200 all through the service's pods rolled, its naming left as it was"
counted rolled shared
pass "each DataPlane limits across its pods as one with the service's pods rolled"
