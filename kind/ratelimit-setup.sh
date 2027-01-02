# What kind/ratelimit.sh and kind/chaos.sh share, sourced by each, not run: a kind cluster
# with the rate-limiting service deployed through the operator, its install applied as a
# user would (docs/05 §2, 06 §4), and the load and checks they make on it.
#
# The script sourcing it has set `set -euo pipefail` and stands at the repository's root.
# `set_up <version>` makes the cluster and everything but the rate-limiting resources;
# `declared "<limits>"` then applies ControlPlane `edge`, declaring its service of every
# default (three pods), and its two DataPlanes, two pods each, `sync`, Synchronous, and
# `async`, Asynchronous, each behind an Ingress of its own class for host
# <dataplane>.example, one backend behind both, both running the limits given (lines of
# `limit`). Load comes as a client outside the cluster sends it: from this host, through
# each DataPlane's Service at its node port (kind has no load balancer), a connection for
# each request, so that kube-proxy picks the pod; from one address, which the Service keeps,
# so that every request is of one `client` key.
#
# Both binaries are built from the repository as it is checked out, a release build on this
# host, put alone in an image of this host's distribution (kind/discovery/Dockerfile),
# tagged edgerush:dev as install/operator.yaml names it, and loaded into the cluster: Linux
# only. Nothing here reads or writes the user's own kubeconfig: every kubectl is given the
# cluster's. With KEEP=1 the cluster is left for a look.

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

# The rate-limiting service's Deployment (and its Services' prefix).
rl=edgerush-ratelimit-edge

k() { kubectl --kubeconfig "$kubeconfig" "$@"; }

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
# Whether condition $3 of resource $1 in namespace $2 is of the resource's latest generation.
latest() {
    k -n "$2" get "$1" -o jsonpath="{.metadata.generation} {.status.conditions[?(@.type==\"$3\")].observedGeneration}" 2>/dev/null |
        awk '{ exit !($1 != "" && $1 == $2) }'
}
# Waits up to $5 seconds for condition $3 of $1 in $2 to be "$4".
condition_is() {
    for _ in $(seq 1 $(($5 * 5))); do
        [ "$(condition "$1" "$2" "$3")" = "$4" ] && return 0
        sleep 0.2
    done
    return 1
}

# Makes the cluster of Kubernetes version $1, builds the image and loads it, installs the
# operator and the backend. Sets `name`, `kubeconfig` (exported as KUBECONFIG), `work` (a
# directory of its own, removed at exit), `node` (where this host reaches the node) and
# `load_pids`; at exit, stops any load left and deletes the cluster unless KEEP=1.
set_up() {
    version=$1
    name="edgerush-${version//./-}"
    kubeconfig=$(kind/cluster.sh up "$version")
    export KUBECONFIG="$kubeconfig"
    work=$(mktemp -d)
    load_pids=()
    trap finish EXIT

    echo "== building the binaries and their image"
    cargo build -q --release --locked -p edgerush -p edgerush-ratelimit-service
    local image=target/kind/image
    rm -rf "$image" && mkdir -p "$image"
    cp target/release/edgerush target/release/edgerush-ratelimit-service "$image/"
    sed "s|BASE|$BASE|" kind/discovery/Dockerfile > "$image/Dockerfile"
    docker build -q -t edgerush:dev "$image" >/dev/null
    kind load docker-image edgerush:dev --name "$name" >/dev/null

    echo "== installing"
    local install=crates/planes/install
    k apply --server-side -f "$install/gateway.edgerush.dev_controlplanes.yaml" \
        -f "$install/gateway.edgerush.dev_dataplanes.yaml" \
        -f "$install/gateway.edgerush.dev_platformdefaults.yaml" \
        -f "$install/gateway.edgerush.dev_ratelimitpolicies.yaml" \
        -f "$install/gateway.edgerush.dev_authpolicies.yaml" \
        -f "$install/gateway.edgerush.dev_routepolicies.yaml" \
        -f "$install/gateway.edgerush.dev_accesspolicies.yaml" \
        -f "$install/gateway.edgerush.dev_trafficpolicies.yaml" \
        -f "$install/gateway.edgerush.dev_filters.yaml" \
        -f "$install/roles.yaml" -f "$install/admission.yaml" >/dev/null
    k wait --for condition=Established --timeout=60s \
        crd/controlplanes.gateway.edgerush.dev crd/dataplanes.gateway.edgerush.dev \
        crd/platformdefaults.gateway.edgerush.dev crd/ratelimitpolicies.gateway.edgerush.dev crd/authpolicies.gateway.edgerush.dev \
        crd/routepolicies.gateway.edgerush.dev \
        crd/accesspolicies.gateway.edgerush.dev \
        crd/trafficpolicies.gateway.edgerush.dev crd/filters.gateway.edgerush.dev >/dev/null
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
    local plane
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
    # Its image is pulled afresh in each cluster; a DataPlane answers 503 until it is Ready.
    k -n edge rollout status deploy/shop --timeout=180s >/dev/null || fail "the backend never ran"

    node=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$name-control-plane")
}
finish() {
    for pid in "${load_pids[@]}"; do kill "$pid" 2>/dev/null || true; done
    rm -rf "$work"
    if [ "${KEEP:-}" != 1 ]; then kind/cluster.sh down "$version" >/dev/null; fi
}

# A limit of name $1 for paths under /$1, keyed by client, a bucket of rate $2 a second and
# burst $3: a line of `declared`'s limits.
limit() { echo "      - { name: $1, match: { pathPrefix: /$1 }, key: Client, model: { bucket: { rate: $2/s, burst: $3 } } }"; }

# Applies ControlPlane `edge`, declaring its service of every default, and DataPlanes `sync`
# and `async` of it, each running limits $1.
declared() {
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
$1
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
$1
EOF
}

# The control plane's naming of the service's pods: "<generation> <members named>".
naming() {
    k -n edge get controlplane edge \
        -o jsonpath='{.status.rateLimiting.naming.generation} {.status.rateLimiting.naming.named[*].member}' 2>/dev/null |
        awk '{ print $1, NF - 1 }'
}
# The member ids named, for telling one naming from another.
members() { k -n edge get controlplane edge -o jsonpath='{.status.rateLimiting.naming.named[*].member}' 2>/dev/null; }
service_ready() { [ "$(k -n edge get deploy $rl -o jsonpath='{.status.readyReplicas}' 2>/dev/null)" = 3 ]; }
# Waits for the service named and Ready, and the ControlPlane programmed. `served` waits
# for both DataPlanes served as of their latest generation, their `Served` reason $1, and
# programmed, by pods all of their latest template.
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
    local plane
    for plane in sync async; do
        until_true "latest dataplane/$plane edge Served && latest dataplane/$plane edge Programmed" 120 ||
            fail "DataPlane $plane is not served or programmed as of its latest generation: $(k -n edge get dataplane "$plane" -o jsonpath='{.metadata.generation} {.status.conditions}')"
        condition_is "dataplane/$plane" edge Served "True $1" 120 ||
            fail "DataPlane $plane is not served as $1: $(condition "dataplane/$plane" edge Served)"
        condition_is "dataplane/$plane" edge Programmed "True Programmed" 180 ||
            fail "DataPlane $plane not programmed: $(condition "dataplane/$plane" edge Programmed)"
        k -n edge rollout status "deploy/edgerush-proxy-$plane" --timeout=180s >/dev/null ||
            fail "DataPlane $plane's pods never ran"
    done
}

# DataPlane $1's Service's node port.
node_port() {
    k -n edge get service "edgerush-proxy-$1" -o jsonpath='{.spec.ports[?(@.port==80)].nodePort}'
}
# Waits for both DataPlanes to answer at their node ports: their pods Ready, a node port
# refuses connections until kube-proxy has caught up with them. `/` runs no limit.
answers() {
    [ "$(curl -s -o /dev/null --max-time 5 -w '%{http_code}' -H "host: $1.example" "http://$node:$(node_port "$1")/")" = 200 ]
}
reachable() {
    local plane
    for plane in sync async; do
        until_true "[ -n \"\$(node_port $plane)\" ]" 60 ||
            fail "DataPlane $plane's Service has no node port: $(k -n edge get service "edgerush-proxy-$plane" -o jsonpath='{.spec}')"
        until_true "answers $plane" 60 || fail "DataPlane $plane does not answer at its node port"
    done
}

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
