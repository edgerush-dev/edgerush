#!/usr/bin/env bash
# The rate-limiting service, end to end in a kind cluster (docs/05 §2, 06 §4): a ControlPlane
# declaring it has its pods formed by its controller, and DataPlanes of both modes that
# share counts limit across their pods through it.
#
#   kind/ratelimit.sh 1.37          make the cluster, run every check, delete the cluster
#   KEEP=1 kind/ratelimit.sh 1.37   the same, the cluster left for a look
#
# Both binaries are built from the repository as it is checked out, a release build on this
# host, put alone in an image of this host's distribution (kind/discovery/Dockerfile),
# tagged edgerush:dev as install/operator.yaml names it, and loaded into the cluster: Linux
# only. Everything runs through the operator: the install applied as a user would, then, in
# `edge`, ControlPlane `edge` declaring its rate-limiting service of every default (three
# pods), and two DataPlanes of it, two pods each: `sync`, Synchronous, and `async`,
# Asynchronous, each behind an Ingress of its own class for host <dataplane>.example, one
# backend behind both.
#
# Load comes as a client outside the cluster sends it: from this host, through each
# DataPlane's Service at its node port (kind has no load balancer), a connection for each
# request, so that kube-proxy picks the pod; from one address, which the Service keeps, so
# that every request is of one `client` key. Counted load, over a limit, is a bucket of 20 a
# second and a burst of 20, sent at about three times its rate for 30 s; what each data
# plane admits is judged as 06 §1 has it, R the rate, T the time, B the burst, P the pods:
# the Synchronous at least R·T less 5% and at most R·T and 5% more and one burst; the
# Asynchronous at least the same, and at most R·T and 5% more and a burst for each pod;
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

# What the image is: this host's distribution, the binaries built on it.
BASE="ubuntu:26.04@sha256:c098726dd9b9733f3e885f8de0ef375206a311b0a317eadc40d347b1115fb944"
# agnhost's netexec, the backend: it answers 200 to a GET of any path.
AGNHOST="registry.k8s.io/e2e-test-images/agnhost:2.56@sha256:352a050380078cb2a1c246357a0dfa2fcf243ee416b92ff28b44a01d1b4b0294"

# The counted limit: its rate a second, its burst, how long it is sent, and its data planes'
# pods.
RATE=20
BURST=20
SECONDS_SENT=30
PODS=2

version=${1:?usage: kind/ratelimit.sh <Kubernetes version>}
name="edgerush-${version//./-}"
kubeconfig=$(kind/cluster.sh up "$version")
export KUBECONFIG="$kubeconfig"
k() { kubectl --kubeconfig "$kubeconfig" "$@"; }
work=$(mktemp -d)
load_pids=()
finish() {
    for pid in "${load_pids[@]}"; do kill "$pid" 2>/dev/null || true; done
    rm -rf "$work"
    if [ "${KEEP:-}" != 1 ]; then kind/cluster.sh down "$version" >/dev/null; fi
}
trap finish EXIT

pass() { echo "PASS: $*"; }
# What the operator, the controllers and the service last said, with the failure, for a look.
fail() {
    echo "FAIL: $*"
    echo "-- the operator's last lines:"
    k -n edgerush-system logs deploy/edgerush-operator --tail=20 2>&1 | sed 's/^/   /'
    echo "-- the controllers' last lines:"
    k -n edge logs -l app.kubernetes.io/component=controller --tail=20 --prefix 2>&1 | sed 's/^/   /'
    echo "-- the service's pods, and their last lines:"
    k -n edge get pods -l app.kubernetes.io/component=ratelimit -o wide 2>&1 | sed 's/^/   /'
    k -n edge logs -l app.kubernetes.io/component=ratelimit --tail=10 --prefix 2>&1 | sed 's/^/   /'
    exit 1
}

# Waits up to $2 seconds for `$1` (a command line) to succeed.
until_true() {
    for _ in $(seq 1 $(($2 * 5))); do
        eval "$1" >/dev/null 2>&1 && return 0
        sleep 0.2
    done
    return 1
}
# A condition of resource $1 (kind/name) in namespace $2: "<status> <reason>".
condition() {
    k -n "$2" get "$1" -o jsonpath="{.status.conditions[?(@.type==\"$3\")].status} {.status.conditions[?(@.type==\"$3\")].reason}" 2>/dev/null
}
# Waits up to $5 seconds for condition $3 of $1 in $2 to be "$4".
condition_is() {
    for _ in $(seq 1 $(($5 * 5))); do
        [ "$(condition "$1" "$2" "$3")" = "$4" ] && return 0
        sleep 0.2
    done
    return 1
}

echo "== building the binaries and their image"
cargo build -q --release --locked -p edgerush -p edgerush-ratelimit-service
image=target/kind/image
rm -rf "$image" && mkdir -p "$image"
cp target/release/edgerush target/release/edgerush-ratelimit-service "$image/"
sed "s|BASE|$BASE|" kind/discovery/Dockerfile > "$image/Dockerfile"
docker build -q -t edgerush:dev "$image" >/dev/null
kind load docker-image edgerush:dev --name "$name" >/dev/null

echo "== installing"
install=crates/planes/install
k apply --server-side -f "$install/gateway.edgerush.dev_controlplanes.yaml" \
    -f "$install/gateway.edgerush.dev_dataplanes.yaml" \
    -f "$install/gateway.edgerush.dev_platformdefaults.yaml" \
    -f "$install/gateway.edgerush.dev_ratelimitpolicies.yaml" \
    -f "$install/roles.yaml" -f "$install/admission.yaml" >/dev/null
k wait --for condition=Established --timeout=60s \
    crd/controlplanes.gateway.edgerush.dev crd/dataplanes.gateway.edgerush.dev \
    crd/platformdefaults.gateway.edgerush.dev crd/ratelimitpolicies.gateway.edgerush.dev >/dev/null
k apply --server-side -f "$install/operator.yaml" >/dev/null
k -n edgerush-system rollout status deploy/edgerush-operator --timeout=120s >/dev/null ||
    fail "the operator never ran"

echo "== the backend"
k create namespace edge >/dev/null
k apply -f - >/dev/null <<EOF
apiVersion: apps/v1
kind: Deployment
metadata: { name: shop, namespace: edge }
spec:
  replicas: 1
  selector: { matchLabels: { app: shop } }
  template:
    metadata: { labels: { app: shop } }
    spec:
      containers:
        - name: shop
          image: $AGNHOST
          args: ["netexec", "--http-port=8080"]
          ports: [{ name: http, containerPort: 8080 }]
          readinessProbe: { httpGet: { path: /healthz, port: 8080 }, periodSeconds: 1 }
---
apiVersion: v1
kind: Service
metadata: { name: shop, namespace: edge }
spec:
  selector: { app: shop }
  ports: [{ name: http, port: 80, targetPort: http }]
EOF
for plane in sync async; do
    k apply -f - >/dev/null <<EOF
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata: { name: $plane, namespace: edge }
spec:
  ingressClassName: edge.$plane
  rules:
    - host: $plane.example
      http:
        paths:
          - path: /
            pathType: Prefix
            backend: { service: { name: shop, port: { name: http } } }
EOF
done

echo "== the service declared"
# The limits both DataPlanes run: one counted for each phase, by path; `warm`, which each
# phase sends to first, so that its count starts with the data planes' streams to the
# service open; and `steady`, of the counted limit's rate and burst, sent near its rate
# through the service's rollout, so that a count taken twice or carried wrongly shows as a
# refusal.
limit() { echo "      - { name: $1, match: { pathPrefix: /$1 }, key: Client, model: { bucket: { rate: $2/s, burst: $3 } } }"; }
limits="$(limit warm 1000 1000)
$(limit steady "$RATE" "$BURST")
$(for phase in shared local again rolled; do limit "$phase" "$RATE" "$BURST"; done)"
k apply -f - >/dev/null <<EOF
apiVersion: gateway.edgerush.dev/v1alpha1
kind: ControlPlane
metadata: { name: edge, namespace: edge }
spec:
  webhook: { enabled: false }
  rateLimiting:
    service: {}
---
apiVersion: gateway.edgerush.dev/v1alpha1
kind: DataPlane
metadata: { name: sync, namespace: edge }
spec:
  controlPlaneRef: { name: edge }
  ingress: { httpPort: 80, httpsPort: 443 }
  replicas: { min: $PODS }
  rateLimiting:
    mode: Synchronous
    synchronous: { timeoutMs: 20, whenUnreachable: Local, healthCheck: { intervalMs: 100, timeoutMs: 200, misses: 3 } }
    global:
$limits
---
apiVersion: gateway.edgerush.dev/v1alpha1
kind: DataPlane
metadata: { name: async, namespace: edge }
spec:
  controlPlaneRef: { name: edge }
  ingress: { httpPort: 80, httpsPort: 443 }
  replicas: { min: $PODS }
  rateLimiting:
    mode: Asynchronous
    global:
$limits
EOF

rl=edgerush-ratelimit-edge
# The control plane's naming of the service's pods: "<generation> <members named>".
naming() {
    k -n edge get controlplane edge \
        -o jsonpath='{.status.rateLimiting.naming.generation} {.status.rateLimiting.naming.named[*].member}' 2>/dev/null |
        awk '{ print $1, NF - 1 }'
}
# The member ids named, for telling one naming from another.
members() { k -n edge get controlplane edge -o jsonpath='{.status.rateLimiting.naming.named[*].member}' 2>/dev/null; }
service_ready() { [ "$(k -n edge get deploy $rl -o jsonpath='{.status.readyReplicas}' 2>/dev/null)" = 3 ]; }
# Waits for the service named and Ready, the ControlPlane programmed and both DataPlanes
# served as $1 says ("Served" or "ServedAsLocal") by pods all of their latest template.
formed() {
    # The first naming names the pods answering when it is made; any not yet listening
    # join the cluster after (06 §4), and are Ready once they do.
    until_true '[ "$(naming | cut -d" " -f1)" = 1 ] && [ "$(naming | cut -d" " -f2)" -ge 1 ]' 180 ||
        fail "the service's pods are not named, generation 1: '$(naming)'"
    until_true service_ready 180 ||
        fail "the service's pods are not all Ready: $(k -n edge get deploy $rl -o jsonpath='{.status}')"
    condition_is controlplane/edge edge Programmed "True Programmed" 120 ||
        fail "ControlPlane edge, its service formed: $(condition controlplane/edge edge Programmed)"
}
served() {
    for plane in sync async; do
        condition_is "dataplane/$plane" edge Served "True $1" 120 ||
            fail "DataPlane $plane is not served as $1: $(condition "dataplane/$plane" edge Served)"
        condition_is "dataplane/$plane" edge Programmed "True Programmed" 180 ||
            fail "DataPlane $plane not programmed: $(condition "dataplane/$plane" edge Programmed)"
        k -n edge rollout status "deploy/edgerush-proxy-$plane" --timeout=180s >/dev/null ||
            fail "DataPlane $plane's pods never ran"
    done
}
formed
served Served
pass "the service declared is named by its control plane, generation 1, its three pods Ready; its DataPlanes served"

# Where this host reaches the node, and DataPlane $1's Service there.
node=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$name-control-plane")
node_port() {
    k -n edge get service "edgerush-proxy-$1" -o jsonpath='{.spec.ports[?(@.port==80)].nodePort}'
}
for plane in sync async; do
    until_true "[ -n \"\$(node_port $plane)\" ]" 60 ||
        fail "DataPlane $plane's Service has no node port: $(k -n edge get service "edgerush-proxy-$plane" -o jsonpath='{.spec}')"
done

# Sends GETs of path $2 to DataPlane $1 from $3 clients, each a request every $4 s, a
# connection each, for $5 s or until file $7 is made; writes every answer's status, one a
# line, to file $6, 000 where none came. In the background; its workers in `load_pids`.
load() {
    local url="http://$node:$(node_port "$1")$2" pause=$4 out=$6 stop=$7
    local deadline=$(($(date +%s%N) + $5 * 1000000000))
    : >"$out"
    for _ in $(seq 1 "$3"); do
        (
            while [ "$(date +%s%N)" -lt "$deadline" ] && [ ! -e "$stop" ]; do
                curl -s -o /dev/null --max-time 5 -w '%{http_code}\n' -H "host: $1.example" "$url" || true
                sleep "$pause"
            done >>"$out"
        ) &
        load_pids+=($!)
    done
}
# Waits for every load sent.
landed() {
    for pid in "${load_pids[@]}"; do wait "$pid" || true; done
    load_pids=()
}
# How many answers of file $2 were status $1.
answered() { grep -cx "$1" "$2" || true; }
# Whether $1 lies within [$2, $3], the bounds rounded as awk computes them.
within() { awk -v n="$1" -v low="$2" -v high="$3" 'BEGIN { exit !(n >= low && n <= high) }'; }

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
