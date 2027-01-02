#!/usr/bin/env bash
# The config stream, end to end in a kind cluster (02 §4, 03 §10): an Ingress applied is
# translated by the control plane and served by a data plane that takes its config from it;
# and the admission webhook, which the cluster's API server asks (04 §3).
#
#   kind/stream.sh 1.37          make the cluster, run every check, delete the cluster
#   KEEP=1 kind/stream.sh 1.37   the same, the cluster left for a look
#
# The operator, the control plane and the data plane are one binary, built from the
# repository as it is checked out, a release build on this host, put alone in an image of
# this host's distribution (kind/discovery/Dockerfile), tagged edgerush:dev as
# install/operator.yaml names it, and loaded into the cluster: Linux only, on Ubuntu 26.04
# as the laptop is. Everything runs through the operator (05): the install applied as a
# user would, then ControlPlane `edge` and DataPlane `web`, in `edge`, so that the shipped
# roles are the rights under test. The control plane, two replicas, watches the namespaces
# labelled team=web, `shop` and `blog`, as PlatformDefaults allows it; its webhook is off
# until the last checks, as it would refuse Ingresses the checks before leave out. A backend
# Service in `shop` sits behind an Ingress of class `edge.web`, for host shop.example; the
# data plane dials the control plane at edgerush-controller-edge.edge.svc:9443, on
# certificates it signs from the authority it makes (05 §2), and is reached by
# `kubectl port-forward`. The certificates of listeners and backends are made here with
# openssl. Where a check needs the operator out of the way, it is stopped, and started
# again after. Then:
#   - the stream runs on the control plane's certificates, the data plane's of its ID, and
#     one written again is taken into the data plane's pod with no restart;
#   - an edit of the DataPlane made while the operator is stopped is not served, and is
#     once the operator is back and has accepted its generation;
#   - the data plane named as a Gateway, the control plane says the Gateway API's CRDs are
#     not installed, and the Ingress is served on its own port, 80; installed, each kind is
#     followed, its CRD read by name alone as RBAC allows, and every request to the Ingress
#     answered as they come and the operator makes the GatewayClass and the Gateway, its
#     `http` listener sharing the port;
#     an HTTPRoute attached to the Gateway, of this controller's class, is served beside
#     the Ingress, from one data plane, and on the Gateway's other port alone, where the
#     Ingress is not; the GatewayClass, the Gateway and the
#     HTTPRoute say they are accepted, of their generation, the Gateway the data plane's
#     address and its route, and programmed once the data plane runs it, as the replicas
#     report; an HTTPRoute in `blog` led to `shop`'s Service
#     answers 500 until a ReferenceGrant in `shop` allows it, and again once it is deleted;
#     an HTTPRoute and an Ingress of one host and path are ranked by when the cluster made
#     them, whichever API each is of: the older takes the requests, the other is said
#     shadowed;
#     an HTTPRoute's redirect that states only a host sends the client to the listener's
#     port; a GRPCRoute's method is called through the data plane, served by agnhost's
#     gRPC health server, another method and any once the route is gone answered
#     UNIMPLEMENTED, and the route says it is accepted; a browser's grpc-web call of it is
#     bridged once its rule names a Filter that is there, the rule answering UNAVAILABLE
#     while the Filter is not, and a page of another origin may make it, its preflight
#     answered, once the rule names one of CORS too; an Ingress annotated with the bridge's
#     Filter has the call bridged as well, answering 500 and an Event saying why while the
#     Filter is not there; on a port a TLS Passthrough
#     listener shares with an HTTPS one, a TLSRoute's name is carried to its backend,
#     whose own certificate the client is shown, a name of the TLS listener's no route
#     takes is closed, and the HTTPS listener's name served, the route said accepted; a
#     TCP listener's connections are carried to its oldest TCPRoute's backend, a newer
#     route accepted and counted but reached only once the older is gone, and every
#     connection closed with none; a UDP listener beside an HTTP one of its port number
#     carries a datagram to its UDPRoute's backend and the answer back, as a pod's /dial
#     sees it, and answers nothing with no route, the route said accepted, and
#     UnsupportedProtocol once led to a TCP port; an HTTPRoute's backend that a
#     BackendTLSPolicy covers is reached over TLS, verified by a ConfigMap's authority and
#     the policy's hostname, a wrong hostname or authority, the ConfigMap's change taken
#     in, or a ConfigMap not there answered 5xx, and the policy says so of the Gateway, and
#     nothing once no route reaches it;
#   - the control plane writes the data plane's Service, Ingress's two ports listed before
#     the Gateway is, a listener's port added as it is bound and taken away with it, a UDP
#     listener's datagrams answered through the Service; the Ingress's status says the
#     Service's address, its cluster IP;
#   - an Ingress changed is served as it now says; left out, it says no address, and
#     taken back, the address again;
#   - asked to reach its Service by the Service's own address, it is served through the
#     cluster's DNS and kube-proxy, and served again once it no longer asks;
#   - an EndpointSlice written by hand to point at the data plane's own pod is not sent
#     to, and that is said; nor one pointed at a control-plane pod, whose address the
#     control plane reads from its own Service's EndpointSlices and sends on the stream, and again
#     once a replica that took over is a new pod;
#   - with the node labelled with a zone, and the data plane told its own Service, an
#     EndpointSlice written by hand that hints one backend pod for that zone and another
#     for one elsewhere has every request go to the first, and to both once one is
#     unhinted;
#   - the control plane's leader gone, the other replica takes its Lease and writes status;
#   - requests without pause to the Ingress and the HTTPRoute, through the control plane
#     stopped and back, are every one answered 200;
#   - with the control plane gone, the data plane serves on;
#   - a data plane started while it is gone waits for its first config, serving nothing and
#     not Ready, the one it would replace serving on, and serves once the control plane is
#     back;
#   - the webhook turned on and registered by the operator, an Ingress of the class that
#     would be left out is refused,
#     with why, one that would not is admitted, and one of another class, however it is.
# Each check says PASS or FAIL; the first FAIL ends the run with status 1. Nothing here
# reads or writes the user's own kubeconfig: every kubectl is given the cluster's.
set -euo pipefail

cd "$(dirname "$0")/.."

# What the image is: this host's distribution, the binary built on it.
BASE="ubuntu:26.04@sha256:c098726dd9b9733f3e885f8de0ef375206a311b0a317eadc40d347b1115fb944"
# agnhost's netexec, the backend: it answers /hostname with its pod's name.
AGNHOST="registry.k8s.io/e2e-test-images/agnhost:2.56@sha256:352a050380078cb2a1c246357a0dfa2fcf243ee416b92ff28b44a01d1b4b0294"

version=${1:?usage: kind/stream.sh <Kubernetes version>}
name="edgerush-${version//./-}"
kubeconfig=$(kind/cluster.sh up "$version")
export KUBECONFIG="$kubeconfig"
k() { kubectl --kubeconfig "$kubeconfig" "$@"; }
# The zone a cloud's nodes are labelled with, before any pod is placed: the EndpointSlice
# controller writes each endpoint's zone from its node's (03 §6).
k label nodes --all topology.kubernetes.io/zone=zone-a --overwrite >/dev/null
forward_pid=
finish() {
    [ -n "$forward_pid" ] && kill "$forward_pid" 2>/dev/null || true
    if [ "${KEEP:-}" != 1 ]; then kind/cluster.sh down "$version" >/dev/null; fi
}
trap finish EXIT

pass() { echo "PASS: $*"; }
# What the data plane last said, with the failure, for a look.
fail() {
    echo "FAIL: $*"
    echo "-- the data plane's last lines:"
    k -n edge logs deploy/edgerush-proxy-web --tail=15 2>&1 | sed 's/^/   /'
    echo "-- the operator's last lines:"
    k -n edgerush-system logs deploy/edgerush-operator --tail=10 2>&1 | sed 's/^/   /'
    exit 1
}

echo "== building the binaries and their image"
cargo build -q --release --locked -p edgerush -p edgerush-ratelimit-service
image=target/kind/image
rm -rf "$image" && mkdir -p "$image"
cp target/release/edgerush target/release/edgerush-ratelimit-service "$image/"
sed "s|BASE|$BASE|" kind/discovery/Dockerfile > "$image/Dockerfile"
docker build -q -t edgerush:dev "$image" >/dev/null
kind load docker-image edgerush:dev --name "$name" >/dev/null

echo "== the authority of the listeners' and backends' certificates"
pki=target/kind/stream-pki
rm -rf "$pki" && mkdir -p "$pki"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
    -subj "/CN=edgerush stream" -keyout "$pki/ca.key" -out "$pki/ca.crt" 2>/dev/null
# A certificate of the authority's for $1, named $2.
issue() {
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$2" \
        -keyout "$pki/$1.key" -out "$pki/$1.csr" 2>/dev/null
    openssl x509 -req -in "$pki/$1.csr" -CA "$pki/ca.crt" -CAkey "$pki/ca.key" -days 1 \
        -extfile <(printf 'subjectAltName=DNS:%s' "$2") -out "$pki/$1.crt" 2>/dev/null
}

echo "== installing"
install=crates/planes/install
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
# The operator stopped, so that what it would put back stays as a check leaves it, and
# started again.
operator_stop() {
    k -n edgerush-system scale deploy/edgerush-operator --replicas=0 >/dev/null
    for _ in $(seq 1 300); do
        [ -z "$(k -n edgerush-system get pod -l app.kubernetes.io/component=operator -o name)" ] && return 0
        sleep 0.2
    done
    fail "the operator never stopped"
}
operator_start() {
    k -n edgerush-system scale deploy/edgerush-operator --replicas=1 >/dev/null
    k -n edgerush-system rollout status deploy/edgerush-operator --timeout=120s >/dev/null ||
        fail "the operator never ran again"
}

echo "== deploying"
# The pods the operator makes, by the labels it gives them.
PROXY=app.kubernetes.io/component=proxy,gateway.edgerush.dev/data-plane=web
CONTROL=app.kubernetes.io/component=controller,gateway.edgerush.dev/control-plane=edge
k apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Namespace
metadata: { name: shop, labels: { team: web } }
---
apiVersion: v1
kind: Namespace
metadata: { name: blog, labels: { team: web } }
---
apiVersion: v1
kind: Namespace
metadata: { name: edge }
---
# The backend: agnhost's netexec, which answers /hostname with the name of its pod.
apiVersion: apps/v1
kind: Deployment
metadata: { name: web, namespace: shop }
spec:
  replicas: 1
  selector: { matchLabels: { app: web } }
  template:
    metadata: { labels: { app: web } }
    spec:
      containers:
        - name: web
          image: $AGNHOST
          args: ["netexec", "--http-port=8080"]
          ports: [{ name: http, containerPort: 8080 }]
          readinessProbe: { httpGet: { path: /healthz, port: 8080 }, periodSeconds: 1 }
---
apiVersion: v1
kind: Service
metadata: { name: web, namespace: shop }
spec:
  selector: { app: web }
  ports: [{ name: http, port: 80, targetPort: http }]
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata: { name: web, namespace: shop }
spec:
  ingressClassName: edge.web
  rules:
    - host: shop.example
      http:
        paths:
          - path: /
            pathType: Prefix
            backend: { service: { name: web, port: { name: http } } }
---
# What the platform allows: ControlPlanes of edge may watch team web's namespaces.
apiVersion: gateway.edgerush.dev/v1alpha1
kind: PlatformDefaults
metadata: { name: default }
spec:
  watchScopes:
    - controlPlanes: { namespaceSelector: { matchLabels: { kubernetes.io/metadata.name: edge } } }
      namespaces: { from: Selector, selector: { matchLabels: { team: web } } }
---
apiVersion: gateway.edgerush.dev/v1alpha1
kind: ControlPlane
metadata: { name: edge, namespace: edge }
spec:
  replicas: 2
  watch: { namespaces: { from: Selector, selector: { matchLabels: { team: web } } } }
  webhook: { enabled: false }
---
# Of Ingress, class edge.web, and of the Gateway API, the Gateway edge/web, which takes
# routes and ListenerSets from every namespace; one pod, on a ClusterIP Service, as kind
# has no load balancer.
apiVersion: gateway.edgerush.dev/v1alpha1
kind: DataPlane
metadata: { name: web, namespace: edge }
spec:
  controlPlaneRef: { name: edge }
  ingress: { httpPort: 80, httpsPort: 443, httpsRedirect: false }
  gateway:
    allowedListeners: { namespaces: { from: All } }
    listeners:
      - { name: http, port: 80, protocol: HTTP, allowedRoutes: { namespaces: { from: All } } }
      - { name: alt, port: 8080, protocol: HTTP, allowedRoutes: { namespaces: { from: All } } }
  service: { type: ClusterIP }
EOF
# Waits up to $3 seconds for condition $2 of $1 (kind/name) in edge to be True.
holds() {
    for _ in $(seq 1 $(($3 * 5))); do
        [ "$(k -n edge get "$1" -o jsonpath="{.status.conditions[?(@.type==\"$2\")].status}" 2>/dev/null)" = True ] && return 0
        sleep 0.2
    done
    return 1
}
holds controlplane/edge Accepted 60 || fail "ControlPlane edge was not accepted: $(k -n edge get controlplane edge -o jsonpath='{.status}')"
holds dataplane/web Accepted 60 || fail "DataPlane web was not accepted: $(k -n edge get dataplane web -o jsonpath='{.status}')"
for _ in $(seq 1 300); do
    k -n edge get deploy edgerush-controller-edge edgerush-proxy-web >/dev/null 2>&1 && break
    sleep 0.2
done
k -n shop rollout status deploy/web --timeout=120s >/dev/null
k -n edge rollout status deploy/edgerush-controller-edge --timeout=180s >/dev/null ||
    fail "the control plane never ran"
k -n edge rollout status deploy/edgerush-proxy-web --timeout=180s >/dev/null ||
    fail "the data plane never ran"

# The data plane on localhost:$port, through a port-forward started afresh after a restart,
# on a port of its own each time, so that none waits for the last to let its port go; to
# the pod's port $1, or 80, the Ingress HTTP port, which the Gateway's `http` listener shares.
# A port that speaks TLS is reached as $2, a name its certificate of the stream's authority
# carries.
port=18080
forward() {
    [ -n "$forward_pid" ] && kill "$forward_pid" 2>/dev/null || true
    port=$((port + 1))
    k -n edge port-forward deploy/edgerush-proxy-web "$port:${1:-80}" >/dev/null 2>&1 &
    forward_pid=$!
    for _ in $(seq 1 50); do
        if [ -n "${2:-}" ]; then
            curl -s -o /dev/null --cacert "$pki/ca.crt" --resolve "$2:$port:127.0.0.1"                 "https://$2:$port/" && return 0
        else
            curl -s -o /dev/null "http://127.0.0.1:$port/" && return 0
        fi
        sleep 0.2
    done
    fail "the data plane could not be reached through a port-forward"
}
status() { curl -s -o /dev/null -w '%{http_code}' -H "host: $1" "http://127.0.0.1:$port/hostname"; }
# Waits up to $3 seconds for `status` of host $1 to be $2.
answers() {
    for _ in $(seq 1 $(($3 * 5))); do
        [ "$(status "$1")" = "$2" ] && return 0
        sleep 0.2
    done
    return 1
}
# The one data-plane pod there is, once there is one alone.
pod() {
    for _ in $(seq 1 300); do
        [ "$(k -n edge get pod -l "$PROXY" -o name | grep -c .)" = 1 ] && break
        sleep 0.2
    done
    k -n edge get pod -l "$PROXY" -o jsonpath='{.items[0].metadata.name}'
}
# Waits up to $3 seconds for the logs of deploy or pod $1 to have a line with $2 in it.
# Here and below, grep reads a log whole: with -q it stops at the first match, kubectl,
# still writing, ends on SIGPIPE, and pipefail takes the pipeline for a failure.
said() {
    for _ in $(seq 1 $(($3 * 5))); do
        k -n edge logs "$1" 2>/dev/null | grep -- "$2" >/dev/null && return 0
        sleep 0.2
    done
    return 1
}

said deploy/edgerush-proxy-web "config from the control plane runs" 60 ||
    fail "the data plane never ran a config: $(k -n edge logs deploy/edgerush-proxy-web | tail -5)"

# The data plane's Service, which the control plane writes (05 §2): the ports it lists, as
# `port/protocol`, sorted, a line each.
listed() {
    k -n edge get service edgerush-proxy-web -o jsonpath='{range .spec.ports[*]}{.port}/{.protocol}{"\n"}{end}' 2>/dev/null | sort -n
}
# Waits up to $2 seconds for the Service to list the ports $1 says, a space between them.
listing() {
    for _ in $(seq 1 $(($2 * 5))); do
        [ "$(listed | tr '\n' ' ' | sed 's/ $//')" = "$1" ] && return 0
        sleep 0.2
    done
    return 1
}
listing "80/TCP 443/TCP" 30 ||
    fail "the data plane's Service lists '$(listed | tr '\n' ' ')', not Ingress's two ports"
owner=$(k -n edge get service edgerush-proxy-web -o jsonpath='{.metadata.ownerReferences[0].kind}/{.metadata.ownerReferences[0].name}')
[ "$owner" = DataPlane/web ] || fail "the data plane's Service is owned by '$owner'"
# Its address, which the statuses say.
address=$(k -n edge get service edgerush-proxy-web -o jsonpath='{.spec.clusterIP}')
[ -n "$address" ] || fail "the data plane's Service has no cluster IP"
pass "the control plane writes the data plane's Service, owned by its DataPlane, Ingress's two ports listed"
# Waits up to $3 seconds for the Service to list port $2 (`port/protocol`) if $1 is `with`,
# or not to if `without`.
listing_one() {
    for _ in $(seq 1 $(($3 * 5))); do
        if listed | grep -x "$2" >/dev/null; then
            [ "$1" = with ] && return 0
        else
            [ "$1" = without ] && return 0
        fi
        sleep 0.2
    done
    return 1
}
# Whichever replica the data plane dialled.
said --selector="$CONTROL" "runs config" 10 ||
    fail "the control plane never heard the data plane run its config"

# Waits up to $2 seconds for every control-plane replica's logs, whole, to have a line
# with $1 in it.
control_said() {
    for _ in $(seq 1 $(($2 * 5))); do
        local all=yes
        for replica in $(k -n edge get pod -l "$CONTROL" -o name); do
            k -n edge logs "$replica" 2>/dev/null | grep -- "$1" >/dev/null || all=
        done
        [ -n "$all" ] && return 0
        sleep 0.2
    done
    return 1
}
# Whether a control-plane replica was refused anything of the Gateway API.
refused_any() {
    for replica in $(k -n edge get pod -l "$CONTROL" -o name); do
        k -n edge logs "$replica" 2>/dev/null |
            grep -E "(customresourcedefinitions|gatewayclasses|gateways|listenersets|grpcroutes|tlsroutes|tcproutes|udproutes|httproutes|referencegrants|backendtlspolicies|configmaps|filters).*(403|forbidden)" &&
            return 0
    done
    return 1
}
control_said "httproutes.gateway.networking.k8s.io: not installed" 30 ||
    fail "the control plane never said the Gateway API's CRDs are not installed"
said deploy/edgerush-proxy-web 'listener "port-80" is on 0.0.0.0:80' 60 ||
    fail "without the CRDs, the data plane never bound the Ingress HTTP port: $(k -n edge logs deploy/edgerush-proxy-web | tail -5)"
forward
answers shop.example 200 30 || fail "without the CRDs, the Ingress is not served: $(status shop.example)"
pass "without the Gateway API's CRDs, the control plane says so, and the Ingress is served on its own port, 80"
# The X-Request-ID an answer from host $1 carries, if any: one the data plane made, while
# port 80 generates them.
request_id() {
    curl -s -o /dev/null -D - -H "host: $1" "http://127.0.0.1:$port/hostname" |
        tr -d '\r' | sed -n 's/^x-request-id: //Ip'
}
# Waits up to $2 seconds for answers from host shop.example to carry an X-Request-ID, with
# $1 "yes", or none.
request_ids() {
    for _ in $(seq 1 $(($2 * 5))); do
        if [ -n "$(request_id shop.example)" ]; then
            [ "$1" = yes ] && return 0
        else
            [ "$1" = no ] && return 0
        fi
        sleep 0.2
    done
    return 1
}
request_ids yes 10 || fail "port 80 does not generate request IDs as its default has it"
# Port 80 passing request IDs on, an edit of the DataPlane made while the operator is
# stopped, which it has yet to accept: the last generation accepted is served, and the
# control plane says why; the operator back, it accepts the edit, and it is served.
operator_stop
k -n edge patch dataplane web --type=merge -p '{"spec":{"ports":[{"port":80,"requestId":"Pass"}]}}' >/dev/null
control_said "DataPlane edge/web: the operator has yet to accept it; the DataPlane last accepted is served" 30 ||
    fail "the control plane never said the DataPlane's edit waits on the operator"
sleep 2
request_ids yes 1 || fail "an edit of the DataPlane was served before the operator accepted it"
operator_start
request_ids no 60 || fail "the DataPlane's edit, accepted, was never served"
# And back, port 80 generating them again.
k -n edge patch dataplane web --type=json -p '[{"op":"remove","path":"/spec/ports"}]' >/dev/null
request_ids yes 30 || fail "the DataPlane's edit back, accepted, was never served"
pass "an edit of the DataPlane is served once the operator has accepted its generation, and not before"
# The stream on certificates the control plane made (05 §2): its authority, made by the
# leader, and the data plane's, of its ServiceAccount's ID in the ControlPlane's trust domain.
k -n edge get secret edgerush-controller-edge-authority >/dev/null 2>&1 ||
    fail "the control plane never made its authority"
identity() {
    k -n edge get secret edgerush-proxy-web-identity -o jsonpath='{.data.tls\.crt}' | base64 -d
}
identity | openssl x509 -noout -ext subjectAltName 2>/dev/null |
    grep "URI:spiffe://edge.cluster.local/ns/edge/sa/edgerush-proxy-web" >/dev/null ||
    fail "the data plane's certificate is not of its ID: $(identity | openssl x509 -noout -ext subjectAltName 2>&1)"
pass "the stream runs on certificates the control plane made, the data plane's of its ID"
# Written again, as at half its life: here by its Secret gone, which the leader writes again
# with a new key; the kubelet puts it into the pod's files, which the data plane reads again
# every second, and the pod is not restarted.
fingerprint() { openssl x509 -noout -fingerprint -sha256; }
before=$(identity | fingerprint)
running=$(pod)
k -n edge delete secret edgerush-proxy-web-identity >/dev/null
after=
for _ in $(seq 1 150); do
    after=$(identity 2>/dev/null | fingerprint 2>/dev/null || true)
    [ -n "$after" ] && [ "$after" != "$before" ] && break
    sleep 0.2
done
[ -n "$after" ] && [ "$after" != "$before" ] || fail "the data plane's certificate was never written again"
mounted=
for _ in $(seq 1 600); do
    mounted=$(k -n edge exec "$running" -- cat /etc/edgerush/identity/tls.crt 2>/dev/null | fingerprint 2>/dev/null || true)
    [ "$mounted" = "$after" ] && break
    sleep 0.2
done
[ "$mounted" = "$after" ] || fail "the certificate written again never reached the data plane's pod"
[ "$(k -n edge get pod "$running" -o jsonpath='{.status.containerStatuses[0].restartCount}')" = 0 ] ||
    fail "the data plane's pod restarted"
answers shop.example 200 10 || fail "the Ingress is not served after the certificate was written again"
pass "a certificate written again reaches the data plane's pod with no restart, and it serves on"
# Requests without pause to the Ingress from before the CRDs are installed until its
# Gateway, made after them, is served: Ingress's port, which asks nothing of the Gateway,
# is never let go, and every request is answered (04 §2).
installing=$(mktemp -d)
(
    while [ ! -e "$installing/stop" ]; do
        echo "$(status shop.example)"
    done
) >"$installing/answers" &
loading=$!
sleep 2
# The CRDs are too large for kubectl's client-side record of what it applied.
k create -f crates/gateway-api/crds/ >/dev/null
control_said "httproutes.gateway.networking.k8s.io: served at v1 (Gateway API v1.7.0)" 60 ||
    fail "the control plane never said the Gateway API's CRDs are served"
control_said "listenersets.gateway.networking.k8s.io: served at v1 (Gateway API v1.7.0)" 5 ||
    fail "the control plane never said ListenerSets are served"
control_said "grpcroutes.gateway.networking.k8s.io: served at v1 (Gateway API v1.7.0)" 5 ||
    fail "the control plane never said GRPCRoutes are served"
control_said "tlsroutes.gateway.networking.k8s.io: served at v1 (Gateway API v1.7.0)" 5 ||
    fail "the control plane never said TLSRoutes are served"
control_said "tcproutes.gateway.networking.k8s.io: served at v1 (Gateway API v1.7.0)" 5 ||
    fail "the control plane never said TCPRoutes are served"
control_said "udproutes.gateway.networking.k8s.io: served at v1 (Gateway API v1.7.0)" 5 ||
    fail "the control plane never said UDPRoutes are served"
control_said "backendtlspolicies.gateway.networking.k8s.io: served at v1 (Gateway API v1.7.0)" 5 ||
    fail "the control plane never said BackendTLSPolicies are served"
sleep 3
# The operator makes the GatewayClass and the Gateway, as the DataPlane states it.
for _ in $(seq 1 300); do
    k -n edge get gateway web >/dev/null 2>&1 && break
    sleep 0.2
done
k -n edge get gateway web >/dev/null 2>&1 || fail "the operator never made the Gateway"
k apply -f - >/dev/null <<EOF
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata: { name: web, namespace: shop }
spec:
  parentRefs: [{ name: web, namespace: edge }]
  hostnames: [route.example]
  rules: [{ backendRefs: [{ name: web, port: 80 }] }]
EOF
said deploy/edgerush-proxy-web 'listener "port-8080" is on 0.0.0.0:8080' 60 ||
    fail "the data plane never bound its Gateway's other listener: $(k -n edge logs deploy/edgerush-proxy-web | tail -5)"
answers route.example 200 30 || fail "the HTTPRoute is not served: $(status route.example)"
sleep 2
touch "$installing/stop"
wait "$loading"
total=$(grep -c . "$installing/answers")
# A count of none is grep's failure.
other=$(grep -vc '^200$' "$installing/answers" || true)
[ "$other" = 0 ] && [ "$total" -gt 20 ] ||
    fail "$other of $total requests to the Ingress as the Gateway API came were not answered 200: $(grep -v '^200$' "$installing/answers" | sort | uniq -c | head -5)"
rm -r "$installing"
k -n edge logs deploy/edgerush-proxy-web | grep 'listener "port-80" has drained' >/dev/null &&
    fail "the Ingress HTTP port was let go as the Gateway took it"
pass "the CRDs installed and the Gateway made, all $total requests to the Ingress were answered 200, its port shared with the Gateway's, by $(curl -s -H 'host: shop.example' "http://127.0.0.1:$port/hostname")"
answers shop.example 200 5 || fail "beside the HTTPRoute, the Ingress is not served: $(status shop.example)"
# On the Gateway's other port, the HTTPRoute alone: Ingress is served on its own.
forward 8080
answers route.example 200 30 || fail "on the Gateway's other listener, the HTTPRoute answers $(status route.example)"
answers shop.example 404 5 || fail "on the Gateway's other listener, the Ingress answers $(status shop.example)"
forward
pass "on a port of the Gateway's other than Ingress's, the HTTPRoute is served and the Ingress is not"
refused_any && fail "a control-plane replica was refused something of the Gateway API"
answers shop.example 200 10 || fail "with the Gateway API followed, $(status shop.example)"
pass "installed, the Gateway API's kinds are followed, their CRDs read by name alone, and an HTTPRoute is served beside the Ingress"

# Each object's status as the leader writes it, of the object's generation (04 §6).
stated() { # what, jsonpath, seconds, the object
    local want=$1 path=$2 seconds=$3
    shift 3
    for _ in $(seq 1 $((seconds * 5))); do
        [ "$(k get "$@" -o jsonpath="$path" 2>/dev/null)" = "$want" ] && return 0
        sleep 0.2
    done
    return 1
}
said_of() { k get "$@" -o jsonpath='{.status}'; }
condition() { echo "{.status.conditions[?(@.type==\"$1\")].$2}"; }
stated True "$(condition Accepted status)" 30 gatewayclass edge ||
    fail "the GatewayClass says $(said_of gatewayclass edge)"
stated True "$(condition SupportedVersion status)" 5 gatewayclass edge ||
    fail "the GatewayClass's version is not said supported: $(said_of gatewayclass edge)"
stated True "$(condition Accepted status)" 30 -n edge gateway web ||
    fail "the Gateway says $(said_of -n edge gateway web)"
generation=$(k -n edge get gateway web -o jsonpath='{.metadata.generation}')
stated "$generation" "$(condition Accepted observedGeneration)" 5 -n edge gateway web ||
    fail "the Gateway's status is not of generation $generation: $(said_of -n edge gateway web)"
stated "$address" '{.status.addresses[0].value}' 5 -n edge gateway web ||
    fail "the Gateway does not say the data plane's address: $(said_of -n edge gateway web)"
stated 1 '{.status.listeners[0].attachedRoutes}' 5 -n edge gateway web ||
    fail "the Gateway's listener does not count its route: $(said_of -n edge gateway web)"
stated "edgerush.dev/gateway-controller True"     '{.status.parents[0].controllerName} {.status.parents[0].conditions[?(@.type=="Accepted")].status}'     30 -n shop httproute web || fail "the HTTPRoute says $(said_of -n shop httproute web)"
# Programmed once every ready data-plane pod runs the Gateway's generation, as the replica
# it reaches reports it and the leader merges the reports.
stated True "$(condition Programmed status)" 30 -n edge gateway web ||
    fail "the Gateway is not said programmed: $(said_of -n edge gateway web)"
stated True '{.status.listeners[0].conditions[?(@.type=="Programmed")].status}' 5 -n edge gateway web ||
    fail "the Gateway's listener is not said programmed: $(said_of -n edge gateway web)"
k -n edge get configmap -l gateway.edgerush.dev/acks=edgerush-controller-edge -o name | grep -q . ||
    fail "no replica reports what its data planes run"
refused_any && fail "a control-plane replica was refused a status of the Gateway API"
pass "the GatewayClass, the Gateway and the HTTPRoute say they are accepted, the Gateway its address and its route, each of its generation, and the Gateway programmed once its data plane runs it"

# A listener on a port the data plane cannot bind, 9100, which a container of its own in
# the data plane's pod holds, as its metrics would (03 §10): that listener alone is not
# programmed, still pending, saying the pod and why; the Gateway and its other listeners
# are, as the config runs on every pod (04 §6).
holding() {
    k -n edge get pod "$(pod)" -o jsonpath='{.status.ephemeralContainerStatuses[?(@.name=="holder")].state.running}'
}
k -n edge debug "pod/$(pod)" --quiet --image="$AGNHOST" --container=holder -- \
    /agnhost netexec --http-port=9100 --udp-port=9101 >/dev/null
for _ in $(seq 1 300); do
    [ -n "$(holding)" ] && break
    sleep 0.2
done
[ -n "$(holding)" ] || fail "the container that holds port 9100 never ran"
of_listener() { echo "{.status.listeners[?(@.name==\"$1\")].conditions[?(@.type==\"Programmed\")].$2}"; }
k -n edge patch dataplane web --type=json \
    -p '[{"op":"add","path":"/spec/gateway/listeners/-","value":{"name":"taken","port":9100,"protocol":"HTTP"}}]' >/dev/null
stated False "$(of_listener taken status)" 60 -n edge gateway web ||
    fail "a listener on a port the data plane cannot bind is not said unprogrammed: $(said_of -n edge gateway web)"
stated Pending "$(of_listener taken reason)" 5 -n edge gateway web ||
    fail "a listener the data plane cannot bind is not said pending: $(said_of -n edge gateway web)"
k -n edge get gateway web -o jsonpath="$(of_listener taken message)" | grep -q '^data plane .*9100' ||
    fail "a listener the data plane cannot bind does not say the pod and why: $(said_of -n edge gateway web)"
stated True "$(of_listener http status)" 30 -n edge gateway web ||
    fail "beside a listener not bound, the others are not said programmed: $(said_of -n edge gateway web)"
stated True "$(condition Programmed status)" 5 -n edge gateway web ||
    fail "beside a listener not bound, the Gateway is not said programmed: $(said_of -n edge gateway web)"
answers route.example 200 5 || fail "beside a listener not bound, the HTTPRoute answers $(status route.example)"
k -n edge patch dataplane web --type=json -p '[{"op":"remove","path":"/spec/gateway/listeners/2"}]' >/dev/null
stated "http alt" '{.status.listeners[*].name}' 30 -n edge gateway web ||
    fail "the listener taken away is still said: $(said_of -n edge gateway web)"
pass "a listener on a port its data plane cannot bind alone is not programmed, pending, saying the pod and why; the Gateway and its other listeners are"

# A ListenerSet of shop's, which the Gateway takes from every namespace, adds a listener of
# its own, bound beside the Gateway's; a route naming the ListenerSet is served on it; the
# ListenerSet, the route's parent and the Gateway's count of ListenerSets say so (04 §6).
k apply -f - >/dev/null <<EOF
apiVersion: gateway.networking.k8s.io/v1
kind: ListenerSet
metadata: { name: team, namespace: shop }
spec:
  parentRef: { name: web, namespace: edge }
  listeners: [{ name: team, port: 9090, protocol: HTTP, hostname: team.example }]
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata: { name: team, namespace: shop }
spec:
  parentRefs: [{ kind: ListenerSet, name: team }]
  rules: [{ backendRefs: [{ name: web, port: 80 }] }]
EOF
said deploy/edgerush-proxy-web 'listener "port-9090" is on 0.0.0.0:9090' 60 ||
    fail "the data plane never bound the ListenerSet's listener: $(k -n edge logs deploy/edgerush-proxy-web | tail -5)"
forward 9090
answers team.example 200 30 || fail "the route of the ListenerSet is not served: $(status team.example)"
forward
stated True "$(condition Accepted status)" 30 -n shop listenerset team ||
    fail "the ListenerSet is not said accepted: $(said_of -n shop listenerset team)"
stated True "$(condition Programmed status)" 30 -n shop listenerset team ||
    fail "the ListenerSet is not said programmed: $(said_of -n shop listenerset team)"
stated 1 '{.status.listeners[0].attachedRoutes}' 5 -n shop listenerset team ||
    fail "the ListenerSet's listener does not count its route: $(said_of -n shop listenerset team)"
stated "ListenerSet True" \
    '{.status.parents[0].parentRef.kind} {.status.parents[0].conditions[?(@.type=="Accepted")].status}' \
    30 -n shop httproute team || fail "the route of the ListenerSet says $(said_of -n shop httproute team)"
stated 1 '{.status.attachedListenerSets}' 30 -n edge gateway web ||
    fail "the Gateway does not count the ListenerSet: $(said_of -n edge gateway web)"
k -n shop delete httproute team >/dev/null
k -n shop delete listenerset team >/dev/null
pass "a ListenerSet the Gateway takes adds a listener of its own, a route naming it served there, each said in status"

# Two HTTPS listeners of the Gateway on one port, each with a certificate of its own, are
# told apart by hostname: a request on a connection made for one, by its SNI, for the
# other's host is answered 421, over HTTP/1.1 and HTTP/2, and one for its own host is
# served (03 §3, 04 §2). a.example's certificate is a Secret of the Gateway's own namespace,
# which the control plane reads though it watches shop and blog alone (04 §1);
# b.example's is shop's, which a ReferenceGrant lets the Gateway reach.
for name in a b; do
    issue "shared-$name" "$name.example"
    namespace=shop
    [ "$name" = a ] && namespace=edge
    k -n "$namespace" create secret tls "shared-$name" --cert="$pki/shared-$name.crt" \
        --key="$pki/shared-$name.key" --dry-run=client -o yaml | k apply -f - >/dev/null
done
k -n edge patch dataplane web --type=json -p '[
  {"op":"add","path":"/spec/gateway/listeners/-","value":{"name":"shared-a","port":8443,"protocol":"HTTPS","hostname":"a.example","allowedRoutes":{"namespaces":{"from":"All"}},"tls":{"certificateRefs":[{"name":"shared-a"}]}}},
  {"op":"add","path":"/spec/gateway/listeners/-","value":{"name":"shared-b","port":8443,"protocol":"HTTPS","hostname":"b.example","allowedRoutes":{"namespaces":{"from":"All"}},"tls":{"certificateRefs":[{"name":"shared-b","namespace":"shop"}]}}}
]' >/dev/null
k apply -f - >/dev/null <<EOF
apiVersion: gateway.networking.k8s.io/v1
kind: ReferenceGrant
metadata: { name: shared-certificates, namespace: shop }
spec:
  from: [{ group: gateway.networking.k8s.io, kind: Gateway, namespace: edge }]
  to: [{ group: "", kind: Secret }]
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata: { name: shared, namespace: shop }
spec:
  parentRefs:
    - { name: web, namespace: edge, sectionName: shared-a }
    - { name: web, namespace: edge, sectionName: shared-b }
  rules: [{ backendRefs: [{ name: web, port: 80 }] }]
EOF
said deploy/edgerush-proxy-web 'listener "port-8443" is on 0.0.0.0:8443' 60 ||
    fail "the data plane never bound the HTTPS listeners' port: $(k -n edge logs deploy/edgerush-proxy-web | tail -5)"
stated True "$(of_listener shared-a status)" 60 -n edge gateway web ||
    fail "the HTTPS listener is not said programmed: $(said_of -n edge gateway web)"
forward 8443 a.example
# The status of a request for host $2 on a connection asking for $1, verified against the
# stream's authority, by curl's options $3.
over_tls() {
    curl -s -o /dev/null -w '%{http_code}' --cacert "$pki/ca.crt" --resolve "$1:$port:127.0.0.1" \
        ${3:-} -H "host: $2" "https://$1:$port/hostname"
}
for _ in $(seq 1 150); do
    [ "$(over_tls a.example a.example)" = 200 ] && break
    sleep 0.2
done
[ "$(over_tls a.example a.example)" = 200 ] || fail "a.example over TLS answers $(over_tls a.example a.example)"
[ "$(over_tls b.example b.example)" = 200 ] || fail "b.example over TLS answers $(over_tls b.example b.example)"
for http in --http1.1 --http2; do
    [ "$(over_tls a.example b.example "$http")" = 421 ] ||
        fail "b.example on a connection made for a.example, $http, answers $(over_tls a.example b.example "$http")"
done
forward
k -n shop delete httproute shared >/dev/null
listeners=$(k -n edge get dataplane web -o jsonpath='{.spec.gateway.listeners[*].name}' | wc -w)
k -n edge patch dataplane web --type=json -p "[{\"op\":\"remove\",\"path\":\"/spec/gateway/listeners/$((listeners - 1))\"},{\"op\":\"remove\",\"path\":\"/spec/gateway/listeners/$((listeners - 2))\"}]" >/dev/null
k -n shop delete referencegrant shared-certificates >/dev/null
k -n edge delete secret shared-a >/dev/null
k -n shop delete secret shared-b >/dev/null
pass "two HTTPS listeners on one port are told apart: a request for one's host on a connection made for the other is answered 421, over HTTP/1.1 and HTTP/2"

k apply -f - >/dev/null <<EOF
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata: { name: across, namespace: blog }
spec:
  parentRefs: [{ name: web, namespace: edge }]
  hostnames: [across.example]
  rules: [{ backendRefs: [{ name: web, namespace: shop, port: 80 }] }]
EOF
answers across.example 500 30 || fail "with no ReferenceGrant, another namespace's Service answers $(status across.example)"
k apply -f - >/dev/null <<EOF
apiVersion: gateway.networking.k8s.io/v1
kind: ReferenceGrant
metadata: { name: from-blog, namespace: shop }
spec:
  from: [{ group: gateway.networking.k8s.io, kind: HTTPRoute, namespace: blog }]
  to: [{ group: "", kind: Service, name: web }]
EOF
answers across.example 200 30 || fail "with a ReferenceGrant, another namespace's Service answers $(status across.example)"
k -n shop delete referencegrant from-blog >/dev/null
answers across.example 500 30 || fail "its ReferenceGrant deleted, another namespace's Service answers $(status across.example)"
pass "an HTTPRoute reaches another namespace's Service only while a ReferenceGrant there allows it"

# The HTTPRoute's backend is not there, so it answers 500 where it takes the requests, and
# the Ingress's is, 200. Each has a host of its own too, to know once it is served.
# Creation times are to the second, and of an HTTPRoute and an Ingress made in one second
# the HTTPRoute comes first (04 §1), so each is made more than a second after the other.
ranked_route() {
    k apply -f - >/dev/null <<EOF
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata: { name: ranked, namespace: shop }
spec:
  parentRefs: [{ name: web, namespace: edge }]
  hostnames: [ranked.example, ranked-route.example]
  rules: [{ backendRefs: [{ name: not-there, port: 80 }] }]
EOF
    answers ranked-route.example 500 30 || fail "the HTTPRoute is not served: $(status ranked-route.example)"
}
ranked_route
sleep 1.5
k apply -f - >/dev/null <<EOF
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata: { name: ranked, namespace: shop }
spec:
  ingressClassName: edge.web
  rules:
    - host: ranked.example
      http:
        paths:
          - { path: /, pathType: Prefix, backend: { service: { name: web, port: { number: 80 } } } }
    - host: ranked-ingress.example
      http:
        paths:
          - { path: /, pathType: Prefix, backend: { service: { name: web, port: { number: 80 } } } }
EOF
answers ranked-ingress.example 200 30 || fail "the Ingress is not served: $(status ranked-ingress.example)"
answers ranked.example 500 5 || fail "beside an older HTTPRoute, the Ingress's path answers $(status ranked.example)"
control_said "Ingress shop/ranked: path / (Prefix) on ranked.example is already HTTPRoute shop/ranked's, which comes first" 30 ||
    fail "the control plane never said the Ingress's path is the older HTTPRoute's"
k -n shop delete httproute ranked >/dev/null
answers ranked-route.example 404 30 || fail "the HTTPRoute deleted still answers $(status ranked-route.example)"
answers ranked.example 200 5 || fail "the HTTPRoute gone, the Ingress's path answers $(status ranked.example)"
sleep 1.5
ranked_route
answers ranked.example 200 5 || fail "beside a newer HTTPRoute, the Ingress's path answers $(status ranked.example)"
k -n shop delete httproute ranked >/dev/null
k -n shop delete ingress ranked >/dev/null
pass "an HTTPRoute and an Ingress of one host and path are ranked by age: the older serves it, the other said shadowed"

# A redirect that states only a host sends the client to the listener's port.
k apply -f - >/dev/null <<EOF
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata: { name: moved, namespace: shop }
spec:
  parentRefs: [{ name: web, namespace: edge }]
  hostnames: [moved.example]
  rules: [{ filters: [{ type: RequestRedirect, requestRedirect: { hostname: example.org } }] }]
EOF
# On the Gateway's `alt` listener, whose port is not the scheme's own and so is stated.
forward 8080
answers moved.example 302 30 || fail "the redirecting HTTPRoute answers $(status moved.example)"
location=$(curl -s -o /dev/null -w '%{redirect_url}' -H 'host: moved.example' "http://127.0.0.1:$port/hostname")
[ "$location" = "http://example.org:8080/hostname" ] ||
    fail "the redirect sends the client to $location, not the listener's port"
forward
k -n shop delete httproute moved >/dev/null
pass "an HTTPRoute's redirect of a host alone sends the client there on the listener's port"

# A GRPCRoute: a call of the method it matches is served by its backend, a port of no
# appProtocol spoken to in HTTP/2 in the clear; a method it does not match, and any once it
# is deleted, is answered UNIMPLEMENTED, as a call no route serves is; and the route says
# it is accepted and resolved, of its generation (04 §2, §6).
k apply -f - >/dev/null <<EOF
apiVersion: apps/v1
kind: Deployment
metadata: { name: health, namespace: shop }
spec:
  replicas: 1
  selector: { matchLabels: { app: health } }
  template:
    metadata: { labels: { app: health } }
    spec:
      containers:
        - name: health
          image: $AGNHOST
          args: ["grpc-health-checking", "--port=5000"]
          ports: [{ name: grpc, containerPort: 5000 }]
          readinessProbe: { grpc: { port: 5000 }, periodSeconds: 1 }
---
apiVersion: v1
kind: Service
metadata: { name: health, namespace: shop }
spec:
  selector: { app: health }
  ports: [{ name: grpc, port: 5000, targetPort: grpc }]
---
apiVersion: gateway.networking.k8s.io/v1
kind: GRPCRoute
metadata: { name: health, namespace: shop }
spec:
  parentRefs: [{ name: web, namespace: edge }]
  hostnames: [grpc.example]
  rules:
    - matches: [{ method: { service: grpc.health.v1.Health, method: Check } }]
      backendRefs: [{ name: health, port: 5000 }]
EOF
k -n shop rollout status deploy/health --timeout=120s >/dev/null
grpc=target/kind/grpc
rm -rf "$grpc" && mkdir -p "$grpc"
# A health request of no service named, which agnhost says SERVING of: its frame of five
# bytes, an empty message.
printf '\0\0\0\0\0' > "$grpc/request"
# A call of method $1 of the health service, over HTTP/2 by prior knowledge: the bytes of
# its answer's messages, then its grpc-status, as `00 00 00 00 02 08 01 grpc-status: 0`.
called() {
    curl -s -v --http2-prior-knowledge -H 'host: grpc.example' \
        -H 'content-type: application/grpc' -H 'te: trailers' \
        --data-binary @"$grpc/request" -o "$grpc/answer" \
        "http://127.0.0.1:$port/grpc.health.v1.Health/$1" 2>"$grpc/said" || true
    echo "$(od -An -tx1 "$grpc/answer" | xargs) $(grep -o 'grpc-status: [0-9]*' "$grpc/said")" | xargs
}
# Waits up to $3 seconds for a call of method $1 to come back as $2.
calls() {
    for _ in $(seq 1 $(($3 * 5))); do
        [ "$(called "$1")" = "$2" ] && return 0
        sleep 0.2
    done
    return 1
}
calls Check "00 00 00 00 02 08 01 grpc-status: 0" 30 ||
    fail "the GRPCRoute's method is not served: $(called Check)"
calls Watch "grpc-status: 12" 5 ||
    fail "a method the GRPCRoute does not match comes back as $(called Watch)"
stated "True True" '{.status.parents[0].conditions[?(@.type=="Accepted")].status} {.status.parents[0].conditions[?(@.type=="ResolvedRefs")].status}' \
    30 -n shop grpcroute health || fail "the GRPCRoute says $(said_of -n shop grpcroute health)"
generation=$(k -n shop get grpcroute health -o jsonpath='{.metadata.generation}')
stated "$generation" '{.status.parents[0].conditions[?(@.type=="Accepted")].observedGeneration}' \
    5 -n shop grpcroute health ||
    fail "the GRPCRoute's status is not of generation $generation: $(said_of -n shop grpcroute health)"
refused_any && fail "a control-plane replica was refused something of a GRPCRoute"

# A browser's grpc-web call of the same method, over HTTP/1.1: refused by the backend, as the
# route does not ask for the bridge. Its rule naming a Filter that is not there, a native call
# is answered UNAVAILABLE and the route says why, accepted still; the Filter made, the native
# call is served as before, and the grpc-web one too: the message, then the trailers as a
# frame of the body, grpc-status among them (03 §5, 04 §4).
webbed() {
    curl -s --http1.1 -H 'host: grpc.example' -H 'content-type: application/grpc-web+proto' \
        -H 'x-grpc-web: 1' --data-binary @"$grpc/request" -o "$grpc/web" \
        -w '%{http_code} %{content_type}' "http://127.0.0.1:$port/grpc.health.v1.Health/Check" || true
}
[ "$(webbed)" != "200 application/grpc-web+proto" ] || fail "a grpc-web call is bridged unasked"
k -n shop patch grpcroute health --type=json -p '[{"op":"add","path":"/spec/rules/0/filters","value":[{"type":"ExtensionRef","extensionRef":{"group":"gateway.edgerush.dev","kind":"Filter","name":"grpc-web"}}]}]' >/dev/null
calls Check "grpc-status: 14" 30 ||
    fail "the rule's Filter not there, its method comes back as $(called Check)"
stated "True False BackendNotFound" '{.status.parents[0].conditions[?(@.type=="Accepted")].status} {.status.parents[0].conditions[?(@.type=="ResolvedRefs")].status} {.status.parents[0].conditions[?(@.type=="ResolvedRefs")].reason}' \
    30 -n shop grpcroute health || fail "the rule's Filter not there, the GRPCRoute says $(said_of -n shop grpcroute health)"
k apply -f - >/dev/null <<EOF
apiVersion: gateway.edgerush.dev/v1alpha1
kind: Filter
metadata: { name: grpc-web, namespace: shop }
spec: { grpcWeb: {} }
EOF
calls Check "00 00 00 00 02 08 01 grpc-status: 0" 30 ||
    fail "the rule's Filter made, a native call comes back as $(called Check)"
web=$(webbed)
[ "$web" = "200 application/grpc-web+proto" ] || fail "a grpc-web call of a bridged rule comes back as $web"
[ "$(head -c 7 "$grpc/web" | od -An -tx1 | xargs)" = "00 00 00 00 02 08 01" ] ||
    fail "a grpc-web call's message comes back as $(od -An -tx1 "$grpc/web")"
[ "$(tail -c +8 "$grpc/web" | head -c 1 | od -An -tx1 | xargs)" = 80 ] ||
    fail "a grpc-web call's trailers are not a frame of its body: $(od -An -tx1 "$grpc/web")"
tail -c +8 "$grpc/web" | grep -aq 'grpc-status: *0' ||
    fail "a grpc-web call's trailers say no grpc-status: $(od -An -c "$grpc/web")"
stated "True True" '{.status.parents[0].conditions[?(@.type=="Accepted")].status} {.status.parents[0].conditions[?(@.type=="ResolvedRefs")].status}' \
    30 -n shop grpcroute health || fail "the rule's Filter made, the GRPCRoute says $(said_of -n shop grpcroute health)"
refused_any && fail "a control-plane replica was refused something of a Filter"
pass "a browser's grpc-web call is bridged once the GRPCRoute's rule names a Filter that is there, and not before"

# The same call by a page of another origin: the browser asks first, and is told nothing it
# can use until the rule names a Filter of CORS beside the bridge's; then the preflight is
# answered by the data plane, and the call's answer says the page may read it.
asked() {
    curl -s --http1.1 -X OPTIONS -H 'host: grpc.example' -H 'origin: https://app.example' \
        -H 'access-control-request-method: POST' \
        -H 'access-control-request-headers: content-type,x-grpc-web' -o /dev/null -D - \
        "http://127.0.0.1:$port/grpc.health.v1.Health/Check" | tr -d '\r' || true
}
allows() { grep -qix 'access-control-allow-origin: https://app.example' <<<"$(asked)"; }
allows && fail "a preflight is allowed with no CORS asked for: $(asked)"
k apply -f - >/dev/null <<EOF
apiVersion: gateway.edgerush.dev/v1alpha1
kind: Filter
metadata: { name: app-origin, namespace: shop }
spec:
  cors:
    allowOrigins: ["https://app.example"]
    allowHeaders: [content-type, x-grpc-web, x-user-agent, grpc-timeout]
    exposeHeaders: [grpc-status, grpc-message]
EOF
k -n shop patch grpcroute health --type=json -p '[{"op":"add","path":"/spec/rules/0/filters/-","value":{"type":"ExtensionRef","extensionRef":{"group":"gateway.edgerush.dev","kind":"Filter","name":"app-origin"}}}]' >/dev/null
for _ in $(seq 1 150); do
    allows && break
    sleep 0.2
done
allows || fail "the rule's CORS named, a preflight comes back as $(asked)"
grep -qi '^access-control-allow-headers:.*x-grpc-web' <<<"$(asked)" ||
    fail "a preflight is not told the headers allowed: $(asked)"
read_by=$(curl -s --http1.1 -H 'host: grpc.example' -H 'origin: https://app.example' \
    -H 'content-type: application/grpc-web+proto' -H 'x-grpc-web: 1' \
    --data-binary @"$grpc/request" -o "$grpc/web" -D - \
    "http://127.0.0.1:$port/grpc.health.v1.Health/Check" | tr -d '\r')
grep -qix 'access-control-allow-origin: https://app.example' <<<"$read_by" ||
    fail "a page of the origin allowed may not read its call's answer: $read_by"
grep -qi '^access-control-expose-headers:.*grpc-status' <<<"$read_by" ||
    fail "a page may not read a call's grpc-status: $read_by"
[ "$(head -c 7 "$grpc/web" | od -An -tx1 | xargs)" = "00 00 00 00 02 08 01" ] ||
    fail "a page's grpc-web call comes back as $(od -An -tx1 "$grpc/web")"
pass "a page of another origin may make the call once the GRPCRoute's rule names a Filter of CORS too, its preflight answered"

# An Ingress asks for the same bridge by an annotation, on a port that says it speaks HTTP/2
# (04 §5). The Filter not there, its path answers 500 and an Event on it says why.
k apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Service
metadata: { name: health-h2c, namespace: shop }
spec:
  selector: { app: health }
  ports: [{ name: h2c, port: 5000, targetPort: grpc, appProtocol: kubernetes.io/h2c }]
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: health
  namespace: shop
  annotations: { gateway.edgerush.dev/filters: later }
spec:
  ingressClassName: edge.web
  rules:
    - host: web-grpc.example
      http:
        paths:
          - { path: /, pathType: Prefix, backend: { service: { name: health-h2c, port: { number: 5000 } } } }
EOF
by_ingress() {
    curl -s --http1.1 -H 'host: web-grpc.example' -H 'content-type: application/grpc-web+proto' \
        -H 'x-grpc-web: 1' --data-binary @"$grpc/request" -o "$grpc/web" -w '%{http_code}' \
        "http://127.0.0.1:$port/grpc.health.v1.Health/Check" || true
}
comes_back() { # by_ingress's status, seconds
    for _ in $(seq 1 $(($2 * 5))); do
        [ "$(by_ingress)" = "$1" ] && return 0
        sleep 0.2
    done
    return 1
}
comes_back 500 30 || fail "an Ingress's Filter not there, its path answers $(by_ingress)"
told=
for _ in $(seq 1 150); do
    told=$(k -n shop get events.events.k8s.io -o jsonpath='{range .items[?(@.regarding.name=="health")]}{.reason}: {.note}{"\n"}{end}')
    grep -qF 'Unresolved: path / (Prefix) on web-grpc.example is answered 500: Filter shop/later does not exist' <<<"$told" && break
    sleep 0.2
done
grep -qF 'Filter shop/later does not exist' <<<"$told" ||
    fail "an Ingress's Filter not there, no Event says so: $told"
k -n shop annotate --overwrite ingress health gateway.edgerush.dev/filters="grpc-web, app-origin" >/dev/null
comes_back 200 30 || fail "an Ingress naming a Filter that is there answers $(by_ingress)"
[ "$(head -c 7 "$grpc/web" | od -An -tx1 | xargs)" = "00 00 00 00 02 08 01" ] ||
    fail "a grpc-web call through an Ingress comes back as $(od -An -tx1 "$grpc/web")"
k -n shop delete ingress/health service/health-h2c >/dev/null
pass "an Ingress naming a Filter has a grpc-web call bridged, and answers 500, an Event saying why, while it is not there"
k -n shop delete grpcroute health >/dev/null
calls Check "grpc-status: 12" 30 || fail "the GRPCRoute deleted, its method comes back as $(called Check)"
k -n shop delete deploy/health service/health filter.gateway.edgerush.dev/grpc-web filter.gateway.edgerush.dev/app-origin >/dev/null
pass "a GRPCRoute's method is served by its backend over HTTP/2, another answered UNIMPLEMENTED, and the route says it is accepted"

# A TLS Passthrough listener and an HTTPS one share port 8443, told apart by SNI (04 §2,
# 17 §2): a name a TLSRoute takes is carried to its backend, agnhost's netexec over TLS,
# whose handshake the client makes, shown the backend's own certificate; a name under the
# TLS listener's that no route takes is closed, not answered with an alert; the HTTPS
# listener's name is handshaken by the data plane and served. The TLSRoute says it is
# accepted and resolved, of its generation, which writing it needs tlsroutes/status.
issue tunnel one.tunnel.example
issue secure a.example
k -n shop create secret tls tunnel --cert="$pki/tunnel.crt" --key="$pki/tunnel.key" \
    --dry-run=client -o yaml | k apply -f - >/dev/null
k -n edge create secret tls secure --cert="$pki/secure.crt" --key="$pki/secure.key" \
    --dry-run=client -o yaml | k apply -f - >/dev/null
k apply -f - >/dev/null <<EOF
apiVersion: apps/v1
kind: Deployment
metadata: { name: tunnel, namespace: shop }
spec:
  replicas: 1
  selector: { matchLabels: { app: tunnel } }
  template:
    metadata: { labels: { app: tunnel } }
    spec:
      containers:
        - name: tunnel
          image: $AGNHOST
          args: ["netexec", "--http-port=8443", "--tls-cert-file=/tls/tls.crt", "--tls-private-key-file=/tls/tls.key"]
          ports: [{ name: https, containerPort: 8443 }]
          readinessProbe: { httpGet: { path: /healthz, port: 8443, scheme: HTTPS }, periodSeconds: 1 }
          volumeMounts: [{ name: tls, mountPath: /tls, readOnly: true }]
      volumes: [{ name: tls, secret: { secretName: tunnel } }]
---
apiVersion: v1
kind: Service
metadata: { name: tunnel, namespace: shop }
spec:
  selector: { app: tunnel }
  ports: [{ name: https, port: 8443, targetPort: https }]
---
apiVersion: gateway.networking.k8s.io/v1
kind: TLSRoute
metadata: { name: tunnel, namespace: shop }
spec:
  parentRefs: [{ name: web, namespace: edge, sectionName: tunnels }]
  hostnames: [one.tunnel.example]
  rules: [{ backendRefs: [{ name: tunnel, port: 8443 }] }]
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata: { name: secure, namespace: shop }
spec:
  parentRefs: [{ name: web, namespace: edge, sectionName: secure }]
  rules: [{ backendRefs: [{ name: web, port: 80 }] }]
EOF
k -n edge patch dataplane web --type=json -p '[
  {"op":"add","path":"/spec/gateway/listeners/-","value":{"name":"secure","port":8443,"protocol":"HTTPS","hostname":"a.example","allowedRoutes":{"namespaces":{"from":"All"}},"tls":{"certificateRefs":[{"name":"secure"}]}}},
  {"op":"add","path":"/spec/gateway/listeners/-","value":{"name":"tunnels","port":8443,"protocol":"TLS","hostname":"*.tunnel.example","allowedRoutes":{"namespaces":{"from":"All"}},"tls":{"mode":"Passthrough"}}}
]' >/dev/null
k -n shop rollout status deploy/tunnel --timeout=120s >/dev/null
said deploy/edgerush-proxy-web 'listener "port-8443" is on 0.0.0.0:8443' 60 ||
    fail "the data plane never bound the shared port: $(k -n edge logs deploy/edgerush-proxy-web | tail -5)"
stated True "$(of_listener tunnels status)" 60 -n edge gateway web ||
    fail "the TLS listener is not said programmed: $(said_of -n edge gateway web)"
forward 8443 a.example
# What a client asking for $1 is told for /hostname, verified against the stream's
# authority; its error, where it has no answer, in $pki/said.
told_as() {
    curl -sS --cacert "$pki/ca.crt" --resolve "$1:$port:127.0.0.1" "https://$1:$port/hostname" \
        2>"$pki/said" || true
}
for _ in $(seq 1 150); do
    case "$(told_as one.tunnel.example)" in tunnel-*) break ;; esac
    sleep 0.2
done
case "$(told_as one.tunnel.example)" in
    tunnel-*) ;;
    *) fail "one.tunnel.example is not carried to its backend: $(told_as one.tunnel.example) $(cat "$pki/said")" ;;
esac
[ -z "$(told_as two.tunnel.example)" ] ||
    fail "two.tunnel.example, which no TLSRoute takes, is answered"
grep -qi "alert\|unrecognized" "$pki/said" &&
    fail "two.tunnel.example is refused in a handshake rather than closed: $(cat "$pki/said")"
[ "$(over_tls a.example a.example)" = 200 ] ||
    fail "the HTTPS listener's a.example answers $(over_tls a.example a.example)"
stated "True True" '{.status.parents[0].conditions[?(@.type=="Accepted")].status} {.status.parents[0].conditions[?(@.type=="ResolvedRefs")].status}' \
    30 -n shop tlsroute tunnel || fail "the TLSRoute says $(said_of -n shop tlsroute tunnel)"
generation=$(k -n shop get tlsroute tunnel -o jsonpath='{.metadata.generation}')
stated "$generation" '{.status.parents[0].conditions[?(@.type=="Accepted")].observedGeneration}' \
    5 -n shop tlsroute tunnel ||
    fail "the TLSRoute's status is not of generation $generation: $(said_of -n shop tlsroute tunnel)"
stated 1 '{.status.listeners[?(@.name=="tunnels")].attachedRoutes}' 5 -n edge gateway web ||
    fail "the TLS listener does not count its route: $(said_of -n edge gateway web)"
refused_any && fail "a control-plane replica was refused something of a TLSRoute"
forward
k -n shop delete tlsroute tunnel >/dev/null
k -n shop delete httproute secure >/dev/null
listeners=$(k -n edge get dataplane web -o jsonpath='{.spec.gateway.listeners[*].name}' | wc -w)
k -n edge patch dataplane web --type=json -p "[{\"op\":\"remove\",\"path\":\"/spec/gateway/listeners/$((listeners - 1))\"},{\"op\":\"remove\",\"path\":\"/spec/gateway/listeners/$((listeners - 2))\"}]" >/dev/null
k -n shop delete deploy/tunnel service/tunnel secret/tunnel >/dev/null
k -n edge delete secret secure >/dev/null
pass "on a port TLS Passthrough and HTTPS listeners share, a TLSRoute's name is carried to its backend's own TLS, a name no route takes closed, the HTTPS listener's served, and the route says it is accepted"

# A TCP listener of its own port (04 §2, 17 §1): its connections are carried to the backend
# of its oldest TCPRoute, agnhost's netexec, whatever they say; a newer TCPRoute on it is
# accepted and counted, and never reached, as conformance has it, until the older is gone;
# with none, every connection is closed. The routes say they are accepted and resolved, of
# their generation, which writing them needs tcproutes/status.
k apply -f - >/dev/null <<EOF
apiVersion: apps/v1
kind: Deployment
metadata: { name: older, namespace: shop }
spec:
  replicas: 1
  selector: { matchLabels: { app: older } }
  template:
    metadata: { labels: { app: older } }
    spec:
      containers:
        - name: older
          image: $AGNHOST
          args: ["netexec", "--http-port=8080"]
          ports: [{ name: plain, containerPort: 8080 }]
          readinessProbe: { httpGet: { path: /healthz, port: 8080 }, periodSeconds: 1 }
---
apiVersion: v1
kind: Service
metadata: { name: older, namespace: shop }
spec:
  selector: { app: older }
  ports: [{ name: plain, port: 8080, targetPort: plain }]
---
apiVersion: apps/v1
kind: Deployment
metadata: { name: newer, namespace: shop }
spec:
  replicas: 1
  selector: { matchLabels: { app: newer } }
  template:
    metadata: { labels: { app: newer } }
    spec:
      containers:
        - name: newer
          image: $AGNHOST
          args: ["netexec", "--http-port=8080"]
          ports: [{ name: plain, containerPort: 8080 }]
          readinessProbe: { httpGet: { path: /healthz, port: 8080 }, periodSeconds: 1 }
---
apiVersion: v1
kind: Service
metadata: { name: newer, namespace: shop }
spec:
  selector: { app: newer }
  ports: [{ name: plain, port: 8080, targetPort: plain }]
---
apiVersion: gateway.networking.k8s.io/v1
kind: TCPRoute
metadata: { name: older, namespace: shop }
spec:
  parentRefs: [{ name: web, namespace: edge, sectionName: tcp }]
  rules: [{ backendRefs: [{ name: older, port: 8080 }] }]
EOF
k -n edge patch dataplane web --type=json -p '[
  {"op":"add","path":"/spec/gateway/listeners/-","value":{"name":"tcp","port":9300,"protocol":"TCP","allowedRoutes":{"namespaces":{"from":"All"}}}}
]' >/dev/null
k -n shop rollout status deploy/older --timeout=120s >/dev/null
k -n shop rollout status deploy/newer --timeout=120s >/dev/null
said deploy/edgerush-proxy-web 'listener "port-9300" is on 0.0.0.0:9300' 60 ||
    fail "the data plane never bound the TCP listener's port: $(k -n edge logs deploy/edgerush-proxy-web | tail -5)"
forward 9300
# What a connection to the TCP listener is answered for /hostname: the pod that serves it.
carried() { curl -s --max-time 3 "http://127.0.0.1:$port/hostname" || true; }
for _ in $(seq 1 150); do
    case "$(carried)" in older-*) break ;; esac
    sleep 0.2
done
case "$(carried)" in
    older-*) ;;
    *) fail "the TCP listener's connections are not carried to its TCPRoute's backend: $(carried)" ;;
esac
# Made a second after, so that the cluster has it newer.
sleep 1
k apply -f - >/dev/null <<EOF
apiVersion: gateway.networking.k8s.io/v1
kind: TCPRoute
metadata: { name: newer, namespace: shop }
spec:
  parentRefs: [{ name: web, namespace: edge, sectionName: tcp }]
  rules: [{ backendRefs: [{ name: newer, port: 8080 }] }]
EOF
stated 2 '{.status.listeners[?(@.name=="tcp")].attachedRoutes}' 30 -n edge gateway web ||
    fail "the TCP listener does not count both its routes: $(said_of -n edge gateway web)"
for route in older newer; do
    stated "True True" '{.status.parents[0].conditions[?(@.type=="Accepted")].status} {.status.parents[0].conditions[?(@.type=="ResolvedRefs")].status}' \
        30 -n shop tcproute "$route" || fail "the TCPRoute $route says $(said_of -n shop tcproute "$route")"
    generation=$(k -n shop get tcproute "$route" -o jsonpath='{.metadata.generation}')
    stated "$generation" '{.status.parents[0].conditions[?(@.type=="Accepted")].observedGeneration}' \
        5 -n shop tcproute "$route" ||
        fail "the TCPRoute $route's status is not of generation $generation: $(said_of -n shop tcproute "$route")"
done
for _ in $(seq 1 20); do
    case "$(carried)" in
        older-*) ;;
        *) fail "a connection is not carried to the older TCPRoute's backend: $(carried)" ;;
    esac
done
refused_any && fail "a control-plane replica was refused something of a TCPRoute"
k -n shop delete tcproute older >/dev/null
for _ in $(seq 1 150); do
    case "$(carried)" in newer-*) break ;; esac
    sleep 0.2
done
case "$(carried)" in
    newer-*) ;;
    *) fail "the older TCPRoute deleted, the newer's backend is not reached: $(carried)" ;;
esac
k -n shop delete tcproute newer >/dev/null
for _ in $(seq 1 150); do
    [ -z "$(carried)" ] && break
    sleep 0.2
done
[ -z "$(carried)" ] || fail "with no TCPRoute, a connection is answered: $(carried)"
forward
listeners=$(k -n edge get dataplane web -o jsonpath='{.spec.gateway.listeners[*].name}' | wc -w)
k -n edge patch dataplane web --type=json -p "[{\"op\":\"remove\",\"path\":\"/spec/gateway/listeners/$((listeners - 1))\"}]" >/dev/null
k -n shop delete deploy/older service/older deploy/newer service/newer >/dev/null
pass "a TCP listener's connections are carried to its oldest TCPRoute's backend, a newer route accepted and counted and reached only once the older is gone, and closed with none"

# A UDP listener (04 §2, 24) on the port number of the Gateway's `alt` HTTP listener, a
# socket of its own beside that one's: a datagram to it is carried to its UDPRoute's
# backend, agnhost's netexec over UDP, which answers `hostname` with its pod's name, and the
# answer comes back from the address the datagram came to, as the client's connected socket
# takes no other. No port-forward carries UDP, so the client is the `web` pod's netexec,
# asked through the API server to dial the data plane's pod (/dial: a socket of its own each
# time, and so a session each). The route says it is accepted and resolved, of its
# generation, which writing it needs udproutes/status; with no route the listener's port
# stays bound and answers nothing; led to a Service's port that is not UDP, a route says
# UnsupportedProtocol.
k apply -f - >/dev/null <<EOF
apiVersion: apps/v1
kind: Deployment
metadata: { name: echo, namespace: shop }
spec:
  replicas: 1
  selector: { matchLabels: { app: echo } }
  template:
    metadata: { labels: { app: echo } }
    spec:
      containers:
        - name: echo
          image: $AGNHOST
          args: ["netexec", "--http-port=8080", "--udp-port=8081"]
          ports:
            - { name: http, containerPort: 8080 }
            - { name: datagrams, containerPort: 8081, protocol: UDP }
          readinessProbe: { httpGet: { path: /healthz, port: 8080 }, periodSeconds: 1 }
---
apiVersion: v1
kind: Service
metadata: { name: echo, namespace: shop }
spec:
  selector: { app: echo }
  ports: [{ name: datagrams, port: 8081, protocol: UDP, targetPort: datagrams }]
---
apiVersion: gateway.networking.k8s.io/v1
kind: UDPRoute
metadata: { name: echo, namespace: shop }
spec:
  parentRefs: [{ name: web, namespace: edge, sectionName: udp }]
  rules: [{ backendRefs: [{ name: echo, port: 8081 }] }]
EOF
k -n edge patch dataplane web --type=json -p '[
  {"op":"add","path":"/spec/gateway/listeners/-","value":{"name":"udp","port":8080,"protocol":"UDP","allowedRoutes":{"namespaces":{"from":"All"}}}}
]' >/dev/null
k -n shop rollout status deploy/echo --timeout=120s >/dev/null
said deploy/edgerush-proxy-web 'listener "port-8080-udp" is on 0.0.0.0:8080, over UDP' 60 ||
    fail "the data plane never bound the UDP listener's port: $(k -n edge logs deploy/edgerush-proxy-web | tail -5)"
client=$(k -n shop get pod -l app=web -o jsonpath='{.items[0].metadata.name}')
plane=$(k -n edge get pod "$(pod)" -o jsonpath='{.status.podIP}')
# What netexec's /dial says of a datagram `hostname` sent to the UDP listener: its answers
# and its errors.
dialled() {
    k get --raw "/api/v1/namespaces/shop/pods/$client:8080/proxy/dial?request=hostname&protocol=udp&host=$plane&port=8080&tries=1" 2>&1 || true
}
# What that datagram is answered: the pod that served it, or nothing once netexec stops
# waiting for an answer.
echoed() { dialled | sed -n 's/.*"responses":\["\([^"]*\)".*/\1/p'; }
for _ in $(seq 1 30); do
    case "$(echoed)" in echo-*) break ;; esac
    sleep 1
done
case "$(echoed)" in
    echo-*) ;;
    *) fail "a datagram to the UDP listener is not answered by its UDPRoute's backend: $(dialled)" ;;
esac
# The listener's port on the data plane's Service, over UDP beside the HTTP listener's TCP,
# and a datagram answered through it.
listing_one with 8080/UDP 30 && listing_one with 8080/TCP 1 ||
    fail "with the UDP listener bound, the data plane's Service lists '$(listed | tr '\n' ' ')'"
plane=$address
for _ in $(seq 1 30); do
    case "$(echoed)" in echo-*) break ;; esac
    sleep 1
done
case "$(echoed)" in
    echo-*) ;;
    *) fail "a datagram through the data plane's Service is not answered: $(dialled)" ;;
esac
plane=$(k -n edge get pod "$(pod)" -o jsonpath='{.status.podIP}')
forward 8080
answers route.example 200 30 ||
    fail "beside the UDP listener of its port number, the HTTP listener answers $(status route.example)"
forward
stated 1 '{.status.listeners[?(@.name=="udp")].attachedRoutes}' 30 -n edge gateway web ||
    fail "the UDP listener does not count its route: $(said_of -n edge gateway web)"
stated True "$(of_listener udp status)" 30 -n edge gateway web ||
    fail "the UDP listener is not said programmed: $(said_of -n edge gateway web)"
stated "True True" '{.status.parents[0].conditions[?(@.type=="Accepted")].status} {.status.parents[0].conditions[?(@.type=="ResolvedRefs")].status}' \
    30 -n shop udproute echo || fail "the UDPRoute says $(said_of -n shop udproute echo)"
generation=$(k -n shop get udproute echo -o jsonpath='{.metadata.generation}')
stated "$generation" '{.status.parents[0].conditions[?(@.type=="Accepted")].observedGeneration}' \
    5 -n shop udproute echo ||
    fail "the UDPRoute's status is not of generation $generation: $(said_of -n shop udproute echo)"
refused_any && fail "a control-plane replica was refused something of a UDPRoute"
k -n shop delete udproute echo >/dev/null
for _ in $(seq 1 30); do
    [ -z "$(echoed)" ] && break
    sleep 1
done
[ -z "$(echoed)" ] || fail "with no UDPRoute, a datagram is answered: $(dialled)"
stated 0 '{.status.listeners[?(@.name=="udp")].attachedRoutes}' 30 -n edge gateway web ||
    fail "with no UDPRoute, the UDP listener counts one: $(said_of -n edge gateway web)"
k -n edge logs deploy/edgerush-proxy-web | grep 'listener "port-8080-udp" has drained' >/dev/null &&
    fail "with no UDPRoute, the UDP listener's port was let go"
k apply -f - >/dev/null <<EOF
apiVersion: gateway.networking.k8s.io/v1
kind: UDPRoute
metadata: { name: echo, namespace: shop }
spec:
  parentRefs: [{ name: web, namespace: edge, sectionName: udp }]
  rules: [{ backendRefs: [{ name: web, port: 80 }] }]
EOF
stated "True False UnsupportedProtocol" '{.status.parents[0].conditions[?(@.type=="Accepted")].status} {.status.parents[0].conditions[?(@.type=="ResolvedRefs")].status} {.status.parents[0].conditions[?(@.type=="ResolvedRefs")].reason}' \
    30 -n shop udproute echo ||
    fail "a UDPRoute led to a Service's TCP port says $(said_of -n shop udproute echo)"
k -n shop delete udproute echo >/dev/null
listeners=$(k -n edge get dataplane web -o jsonpath='{.spec.gateway.listeners[*].name}' | wc -w)
k -n edge patch dataplane web --type=json -p "[{\"op\":\"remove\",\"path\":\"/spec/gateway/listeners/$((listeners - 1))\"}]" >/dev/null
k -n shop delete deploy/echo service/echo >/dev/null
listing_one without 8080/UDP 30 && listing_one with 8080/TCP 1 ||
    fail "the UDP listener gone, the data plane's Service lists '$(listed | tr '\n' ' ')'"
pass "a UDP listener beside an HTTP one of its port number carries datagrams to its UDPRoute's backend and back, through the data plane's Service too, its port listed there while it is bound, the route accepted and resolved; with none, its port bound and nothing answered; led to a TCP port, the route says UnsupportedProtocol"

# A BackendTLSPolicy (04 §2, §6): an HTTPRoute's backend, agnhost's netexec over TLS of a
# certificate the stream's authority made for secured.shop.example, is reached over TLS,
# verified against that authority as a ConfigMap's ca.crt has it and by the policy's
# hostname; a hostname its certificate does not carry is answered 5xx, never in the clear,
# and so is another authority once the ConfigMap holds it, the change taken in without a
# restart; a ref to a ConfigMap not there fails closed too. The policy says it is accepted
# and resolved of the Gateway, of its generation, or why not, which writing it needs
# backendtlspolicies/status; once no route of the Gateway reaches it, it says nothing of it.
issue secured secured.shop.example
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
    -subj "/CN=another authority" -keyout "$pki/another.key" -out "$pki/another.crt" 2>/dev/null
k -n shop create secret tls secured --cert="$pki/secured.crt" --key="$pki/secured.key" \
    --dry-run=client -o yaml | k apply -f - >/dev/null
# The ConfigMap of the backend's authority, holding $1's certificate.
authority() {
    k -n shop create configmap backend-ca --from-file=ca.crt="$pki/$1.crt" \
        --dry-run=client -o yaml | k apply -f - >/dev/null
}
authority ca
k apply -f - >/dev/null <<EOF
apiVersion: apps/v1
kind: Deployment
metadata: { name: secured, namespace: shop }
spec:
  replicas: 1
  selector: { matchLabels: { app: secured } }
  template:
    metadata: { labels: { app: secured } }
    spec:
      containers:
        - name: secured
          image: $AGNHOST
          args: ["netexec", "--http-port=8443", "--tls-cert-file=/tls/tls.crt", "--tls-private-key-file=/tls/tls.key"]
          ports: [{ name: https, containerPort: 8443 }]
          readinessProbe: { httpGet: { path: /healthz, port: 8443, scheme: HTTPS }, periodSeconds: 1 }
          volumeMounts: [{ name: tls, mountPath: /tls, readOnly: true }]
      volumes: [{ name: tls, secret: { secretName: secured } }]
---
apiVersion: v1
kind: Service
metadata: { name: secured, namespace: shop }
spec:
  selector: { app: secured }
  ports: [{ name: https, port: 8443, targetPort: https }]
---
apiVersion: gateway.networking.k8s.io/v1
kind: BackendTLSPolicy
metadata: { name: secured, namespace: shop }
spec:
  targetRefs: [{ group: "", kind: Service, name: secured }]
  validation:
    hostname: secured.shop.example
    caCertificateRefs: [{ group: "", kind: ConfigMap, name: backend-ca }]
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata: { name: secured, namespace: shop }
spec:
  parentRefs: [{ name: web, namespace: edge, sectionName: http }]
  hostnames: [secured.example]
  rules: [{ backendRefs: [{ name: secured, port: 8443 }] }]
EOF
k -n shop rollout status deploy/secured --timeout=120s >/dev/null
# What a request for secured.example is answered: the pod's name where it is served, then
# the status.
reached() {
    curl -s --max-time 5 -w ' %{http_code}' -H "host: secured.example" \
        "http://127.0.0.1:$port/hostname" || true
}
# Waits up to $2 seconds for `reached` to match the pattern $1.
reaches() {
    for _ in $(seq 1 $(($2 * 5))); do
        # shellcheck disable=SC2254
        case "$(reached)" in $1) return 0 ;; esac
        sleep 0.2
    done
    return 1
}
reaches 'secured-* 200' 60 ||
    fail "the BackendTLSPolicy's backend is not reached over TLS: $(reached)"
# The jsonpath of the policy's first ancestor's condition of type $1, its field $2.
of_ancestor() { echo "{.status.ancestors[0].conditions[?(@.type==\"$1\")].$2}"; }
stated "True True" "$(of_ancestor Accepted status) $(of_ancestor ResolvedRefs status)" \
    30 -n shop backendtlspolicy secured ||
    fail "the BackendTLSPolicy says $(said_of -n shop backendtlspolicy secured)"
stated "edgerush.dev/gateway-controller Gateway edge web" \
    '{.status.ancestors[*].controllerName} {.status.ancestors[*].ancestorRef.kind} {.status.ancestors[*].ancestorRef.namespace} {.status.ancestors[*].ancestorRef.name}' \
    5 -n shop backendtlspolicy secured ||
    fail "the BackendTLSPolicy's ancestor is not the Gateway's alone: $(said_of -n shop backendtlspolicy secured)"
generation=$(k -n shop get backendtlspolicy secured -o jsonpath='{.metadata.generation}')
stated "$generation" "$(of_ancestor Accepted observedGeneration)" 5 -n shop backendtlspolicy secured ||
    fail "the BackendTLSPolicy's status is not of generation $generation: $(said_of -n shop backendtlspolicy secured)"
# A hostname the backend's certificate does not carry.
k -n shop patch backendtlspolicy secured --type=merge \
    -p '{"spec":{"validation":{"hostname":"wrong.shop.example"}}}' >/dev/null
reaches '* 5[0-9][0-9]' 60 ||
    fail "a hostname the backend's certificate does not carry is not answered 5xx: $(reached)"
generation=$(k -n shop get backendtlspolicy secured -o jsonpath='{.metadata.generation}')
stated "True $generation" "$(of_ancestor Accepted status) $(of_ancestor Accepted observedGeneration)" \
    30 -n shop backendtlspolicy secured ||
    fail "the BackendTLSPolicy's status is not of generation $generation: $(said_of -n shop backendtlspolicy secured)"
k -n shop patch backendtlspolicy secured --type=merge \
    -p '{"spec":{"validation":{"hostname":"secured.shop.example"}}}' >/dev/null
reaches 'secured-* 200' 60 || fail "its hostname given back, the backend is not reached: $(reached)"
# Another authority in the ConfigMap, taken in as it is changed.
authority another
reaches '* 5[0-9][0-9]' 60 ||
    fail "the ConfigMap holding another authority, the backend is not answered 5xx: $(reached)"
authority ca
reaches 'secured-* 200' 60 ||
    fail "the ConfigMap's authority given back, the backend is not reached: $(reached)"
# A ref to a ConfigMap not there: no CA certificate the policy can use, so closed.
k -n shop patch backendtlspolicy secured --type=json \
    -p '[{"op":"replace","path":"/spec/validation/caCertificateRefs/0/name","value":"missing"}]' >/dev/null
stated "False NoValidCACertificate False InvalidCACertificateRef" \
    "$(of_ancestor Accepted status) $(of_ancestor Accepted reason) $(of_ancestor ResolvedRefs status) $(of_ancestor ResolvedRefs reason)" \
    30 -n shop backendtlspolicy secured ||
    fail "a policy of a ConfigMap not there says $(said_of -n shop backendtlspolicy secured)"
reaches '* 5[0-9][0-9]' 60 || fail "a policy of a ConfigMap not there is not answered 5xx: $(reached)"
refused_any && fail "a control-plane replica was refused something of a BackendTLSPolicy"
# No route of the Gateway reaching it, the policy says nothing of the Gateway.
k -n shop delete httproute secured >/dev/null
stated "" '{.status.ancestors[*].controllerName}' 30 -n shop backendtlspolicy secured ||
    fail "a policy no route reaches still says $(said_of -n shop backendtlspolicy secured)"
k -n shop delete backendtlspolicy secured >/dev/null
k -n shop delete deploy/secured service/secured secret/secured configmap/backend-ca >/dev/null
pass "a BackendTLSPolicy's backend is reached over TLS by its ConfigMap's authority and its hostname, a wrong hostname or authority answered 5xx, the ConfigMap's change taken in, and the policy says so of the Gateway"

# What the Ingress's status says, its first address.
says() { k -n shop get ingress web -o jsonpath='{.status.loadBalancer.ingress[0].ip}'; }
# Waits up to $2 seconds for the Ingress's status to say $1.
saying() {
    for _ in $(seq 1 $(($2 * 5))); do
        [ "$(says)" = "$1" ] && return 0
        sleep 0.2
    done
    return 1
}
saying "$address" 30 || fail "the Ingress's status says '$(says)', not the data plane's address"
pass "the Ingress's status says the data plane's address"

k -n shop patch ingress web --type=json \
    -p='[{"op": "replace", "path": "/spec/rules/0/host", "value": "other.example"}]' >/dev/null
answers other.example 200 30 || fail "the Ingress changed is not served: $(status other.example)"
answers shop.example 404 10 || fail "the host taken away still answers $(status shop.example)"
pass "the Ingress changed is served as it now says"

# An annotation translation does not support leaves the Ingress out whole.
k -n shop annotate ingress web nginx.ingress.kubernetes.io/rewrite-target=/ >/dev/null
saying "" 30 || fail "left out, the Ingress's status still says '$(says)'"
k -n shop annotate ingress web nginx.ingress.kubernetes.io/rewrite-target- >/dev/null
saying "$address" 30 || fail "taken back, the Ingress's status says '$(says)'"
answers other.example 200 30 || fail "taken back, the Ingress is not served: $(status other.example)"
pass "left out, the Ingress says no address, and taken back, the address again"

# The data plane resolves the Service's name through the cluster's DNS, as its pod's
# resolv.conf names it, and kube-proxy chooses the pod; a data plane that could not would
# answer 503 for want of an endpoint.
# How many configs the data plane has run from the control plane.
ran() { k -n edge logs deploy/edgerush-proxy-web | grep -c "config from the control plane runs"; }
before=$(ran)
k -n shop annotate ingress web gateway.edgerush.dev/service-upstream=true >/dev/null
for _ in $(seq 1 150); do
    [ "$(ran)" -gt "$before" ] && break
    sleep 0.2
done
[ "$(ran)" -gt "$before" ] || fail "the data plane never ran the config that reaches the Service's address"
answers other.example 200 30 || fail "reached by its Service's address, $(status other.example)"
for _ in $(seq 1 20); do
    [ "$(status other.example)" = 200 ] || fail "reached by its Service's address, $(status other.example)"
done
k -n shop annotate ingress web gateway.edgerush.dev/service-upstream- >/dev/null
answers other.example 200 30 || fail "back on its endpoints, $(status other.example)"
pass "reached by its Service's own address, the Ingress is served through the cluster's DNS"

# A Service of no selector, and its one EndpointSlice written by hand, pointed at $1: the
# data plane must say it is not sent to, as $2, and answer 503 for want of an endpoint.
refused() {
    k apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Service
metadata: { name: loop, namespace: shop }
spec:
  ports: [{ name: http, port: 80, targetPort: 8080 }]
---
apiVersion: discovery.k8s.io/v1
kind: EndpointSlice
metadata:
  name: loop-1
  namespace: shop
  labels: { kubernetes.io/service-name: loop }
addressType: IPv4
ports: [{ name: http, port: 8080 }]
endpoints: [{ addresses: ["$1"] }]
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata: { name: loop, namespace: shop }
spec:
  ingressClassName: edge.web
  rules:
    - host: loop.example
      http:
        paths:
          - { path: /, pathType: Prefix, backend: { service: { name: loop, port: { name: http } } } }
EOF
    said deploy/edgerush-proxy-web "upstream shop/loop/http: $1:8080 is not sent to, as $2" 60 ||
        fail "the data plane never said it refuses $1, as $2"
    answers loop.example 503 10 || fail "an Ingress led to $1 answers $(status loop.example)"
    k -n shop delete ingress loop >/dev/null
    k -n shop delete service loop >/dev/null
    k -n shop delete endpointslice loop-1 >/dev/null
}
# The control-plane pod newest made, and its address.
control() { k -n edge get pod -l "$CONTROL" --sort-by=.metadata.creationTimestamp -o jsonpath='{.items[-1:].status.podIP}'; }

own=$(k -n edge get pod -l "$PROXY" -o jsonpath='{.items[0].status.podIP}')
[ -n "$own" ] || fail "the data plane has no pod address"
refused "$own" "one of the pod's own"
pass "an EndpointSlice pointed at the data plane's own pod is not sent to, and that is said"
peer=$(control)
[ -n "$peer" ] || fail "the control plane has no pod address"
refused "$peer" "one of the gateway's own"
pass "nor one pointed at a control-plane pod, named on the stream"

# Two backend pods, by an EndpointSlice written by hand: the first hinted for zone-a, the
# data plane's, as its own Service's slices say it is; the second for zone-b. Every request
# goes to the first, and to both once the second is unhinted, which turns preference off.
k -n shop scale deploy/web --replicas=2 >/dev/null
k -n shop rollout status deploy/web --timeout=120s >/dev/null
# jsonpath ends no line, which `read` says by failing: whether both were found is checked.
read -r near near_ip far far_ip < <(k -n shop get pod -l app=web \
    -o jsonpath='{range .items[*]}{.metadata.name} {.status.podIP} {end}') || true
[ -n "$far_ip" ] || fail "two backend pods were not found"
zoned() {
    k apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Service
metadata: { name: zoned, namespace: shop }
spec:
  ports: [{ name: http, port: 80, targetPort: 8080 }]
---
apiVersion: discovery.k8s.io/v1
kind: EndpointSlice
metadata:
  name: zoned-1
  namespace: shop
  labels: { kubernetes.io/service-name: zoned }
addressType: IPv4
ports: [{ name: http, port: 8080 }]
endpoints:
  - { addresses: ["$near_ip"], zone: zone-a, hints: { forZones: [{ name: zone-a }] } }
  - { addresses: ["$far_ip"], zone: zone-b$1 }
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata: { name: zoned, namespace: shop }
spec:
  ingressClassName: edge.web
  rules:
    - host: zoned.example
      http:
        paths:
          - { path: /, pathType: Prefix, backend: { service: { name: zoned, port: { name: http } } } }
EOF
}
# Which pods answered $1 requests to zoned.example, each once, in order.
answered() {
    for _ in $(seq 1 "$1"); do
        curl -s -H 'host: zoned.example' "http://127.0.0.1:$port/hostname"
        echo
    done | sort -u | tr '\n' ' '
}
zoned ", hints: { forZones: [{ name: zone-b }] }"
answers zoned.example 200 30 || fail "the zoned Ingress is not served: $(status zoned.example)"
# Until the data plane has its zone and both endpoints, a request may go either way.
for _ in $(seq 1 50); do
    [ "$(answered 10)" = "$near " ] && break
    sleep 0.2
done
[ "$(answered 30)" = "$near " ] || fail "requests did not keep to the zone: $(answered 30)"
zoned ""
both=$(printf '%s\n' "$near" "$far" | sort | tr '\n' ' ')
for _ in $(seq 1 50); do
    [ "$(answered 20)" = "$both" ] && break
    sleep 0.2
done
[ "$(answered 40)" = "$both" ] || fail "with an endpoint unhinted, not both pods answered: $(answered 40)"
k -n shop delete ingress zoned >/dev/null
k -n shop delete service zoned >/dev/null
k -n shop delete endpointslice zoned-1 >/dev/null
k -n shop scale deploy/web --replicas=1 >/dev/null
pass "requests keep to the endpoints hinted for the data plane's zone, and go to all once one is unhinted"

echo "== the leader gone"
# Who holds the Lease: a pod's name, and when it started.
holder() { k -n edge get lease edgerush-controller-edge -o jsonpath='{.spec.holderIdentity}'; }
leader=$(holder)
leader=${leader%_*}
[ -n "$leader" ] || fail "no replica holds the Lease"
said "$leader" "leading, by Lease edge/edgerush-controller-edge" 10 || fail "the leader never said it leads"
k -n edge delete pod "$leader" --wait=false >/dev/null
# Another takes it once it goes unrenewed for 15 s.
took=
for _ in $(seq 1 200); do
    took=$(holder)
    took=${took%_*}
    [ -n "$took" ] && [ "$took" != "$leader" ] && break
    sleep 0.2
done
[ -n "$took" ] && [ "$took" != "$leader" ] || fail "no other replica took the Lease from $leader"
k -n shop annotate ingress web nginx.ingress.kubernetes.io/rewrite-target=/ >/dev/null
saying "" 30 || fail "with $took leading, the status still says '$(says)'"
k -n shop annotate ingress web nginx.ingress.kubernetes.io/rewrite-target- >/dev/null
saying "$address" 30 || fail "with $took leading, the status says '$(says)'"
k -n edge rollout status deploy/edgerush-controller-edge --timeout=120s >/dev/null
pass "the leader gone, $took took the Lease and writes status"
# The replica that took the deleted one's place is a new pod, at a new address, which the
# control plane comes to resolve and sends again.
for _ in $(seq 1 150); do
    [ "$(k -n edge get pod -l "$CONTROL" --field-selector=status.phase=Running -o name | grep -c .)" = 2 ] && break
    sleep 0.2
done
newest=$(control)
[ -n "$newest" ] && [ "$newest" != "$peer" ] || fail "no new control-plane pod took the deleted one's place"
refused "$newest" "one of the gateway's own"
pass "a control-plane pod made since is not sent to either, named on the stream as it changed"

echo "== an outage of the control plane"
# Requests without pause to the Ingress and the HTTPRoute, from before the control plane
# is stopped until after it is back and the data plane has dialled it again: every one
# answered as before (the stage's exit, 11).
outage=$(mktemp -d)
(
    while [ ! -e "$outage/stop" ]; do
        for host in other.example route.example; do
            echo "$host $(status "$host")"
        done
    done
) >"$outage/answers" &
loading=$!
replicas=$(k -n edge get deploy edgerush-controller-edge -o jsonpath='{.spec.replicas}')
sleep 3
operator_stop
k -n edge scale deploy/edgerush-controller-edge --replicas=0 >/dev/null
for _ in $(seq 1 300); do
    [ "$(k -n edge get pod -l "$CONTROL" -o name | grep -c .)" = 0 ] && break
    sleep 0.2
done
said deploy/edgerush-proxy-web "dialled again in" 30 || fail "the data plane never said its stream ended"
sleep 10
k -n edge scale deploy/edgerush-controller-edge --replicas="$replicas" >/dev/null
k -n edge rollout status deploy/edgerush-controller-edge --timeout=120s >/dev/null
# Back, a replica says the data plane runs its config: the one it ran, kept.
back=
for _ in $(seq 1 300); do
    k -n edge logs -l "$CONTROL" --tail=-1 2>/dev/null | grep -q "runs config" && back=yes && break
    sleep 0.2
done
[ -n "$back" ] || fail "no replica back says the data plane runs its config"
sleep 3
touch "$outage/stop"
wait "$loading"
total=$(grep -c . "$outage/answers")
# A count of none is grep's failure.
other=$(grep -vc ' 200$' "$outage/answers" || true)
[ "$other" = 0 ] && [ "$total" -gt 50 ] ||
    fail "$other of $total requests through the outage were not answered 200: $(grep -v ' 200$' "$outage/answers" | sort | uniq -c | head -5)"
rm -r "$outage"
pass "through the control plane's outage and its return, all $total requests to the Ingress and the HTTPRoute were answered 200"

echo "== the control plane gone"
k -n edge scale deploy/edgerush-controller-edge --replicas=0 >/dev/null
for _ in $(seq 1 300); do
    [ "$(k -n edge get pod -l "$CONTROL" -o name | grep -c .)" = 0 ] && break
    sleep 0.2
done
said deploy/edgerush-proxy-web "dialled again in" 30 || fail "the data plane never said its stream ended"
answers other.example 200 5 || fail "with the control plane gone, $(status other.example)"
pass "with the control plane gone, the data plane serves on"

# A pod is Ready once its first config serves (05 §5), so the rollout stalls on the new one,
# the old one kept.
old=$(pod)
k -n edge rollout restart deploy/edgerush-proxy-web >/dev/null
pod=
for _ in $(seq 1 300); do
    pod=$(k -n edge get pod -l "$PROXY" --sort-by=.metadata.creationTimestamp -o jsonpath='{.items[-1:].metadata.name}')
    [ -n "$pod" ] && [ "$pod" != "$old" ] && break
    sleep 0.2
done
[ -n "$pod" ] && [ "$pod" != "$old" ] || fail "the restart made no new data-plane pod"
said "$pod" "waiting for the first config from the control plane" 30 ||
    fail "a data plane started without its control plane did not say it waits"
said "$pod" "dialled again in" 30 || fail "it never said why it cannot dial"
k -n edge logs "$pod" | grep 'listener ".*" is on ' >/dev/null &&
    fail "it bound a listener before its first config"
# Whether pod $1 is Ready: True or False.
ready() { k -n edge get pod "$1" -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}'; }
# Longer than its probe takes to be asked, every 2 s.
sleep 5
[ "$(ready "$pod")" = False ] || fail "with no config, the new pod's Ready is '$(ready "$pod")'"
[ "$(ready "$old")" = True ] || fail "the pod it would replace is not kept: its Ready is '$(ready "$old")'"
answers other.example 200 5 || fail "with the rollout stalled, $(status other.example)"
pass "a data plane started while it is gone waits, serving nothing and not Ready, and the one it would replace serves on"

# The operator back puts the control plane's replicas back.
operator_start
k -n edge rollout status deploy/edgerush-controller-edge --timeout=120s >/dev/null
# Its waits are drawn below a bound that doubles up to 30 s.
said "$pod" "config from the control plane runs" 45 ||
    fail "it never ran a config once the control plane was back"
k -n edge rollout status deploy/edgerush-proxy-web --timeout=120s >/dev/null ||
    fail "the rollout never finished once the control plane was back"
# The old one gone, so that it is the new one that is reached.
[ "$(pod)" = "$pod" ] || fail "the new pod is not the one left: $(pod)"
forward
answers other.example 200 30 || fail "once the control plane is back, $(status other.example)"
pass "once the control plane is back, it serves, and the rollout finishes"

echo "== the admission webhook"
# Turned on, the controller serves it and the operator registers it, once the control
# plane has published its authority's bundle.
k -n edge patch controlplane edge --type=merge -p '{"spec":{"webhook":{"enabled":true}}}' >/dev/null
for _ in $(seq 1 600); do
    k get validatingwebhookconfiguration edgerush-controller-edge >/dev/null 2>&1 && break
    sleep 0.2
done
k get validatingwebhookconfiguration edgerush-controller-edge >/dev/null 2>&1 ||
    fail "the operator never registered the webhook"
k -n edge rollout status deploy/edgerush-controller-edge --timeout=120s >/dev/null
# The API server takes up a registration within moments; until then it admits all.
refused=
for _ in $(seq 1 150); do
    if ! refused=$(k -n shop annotate ingress web nginx.ingress.kubernetes.io/rewrite-target=/ 2>&1); then
        break
    fi
    k -n shop annotate ingress web nginx.ingress.kubernetes.io/rewrite-target- >/dev/null
    refused=
    sleep 0.2
done
[ -n "$refused" ] || fail "an Ingress the data plane would leave out was never refused"
echo "$refused" | grep -q 'denied the request: not supported yet: annotations' ||
    fail "refused, but not for why: $refused"
pass "an Ingress of the class that would be left out is refused, with why"

k -n shop annotate ingress web gateway.edgerush.dev/https-redirect=false >/dev/null ||
    fail "an Ingress that translates was refused"
k -n shop apply --dry-run=server -f - >/dev/null <<EOF ||
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: theirs
  annotations: { nginx.ingress.kubernetes.io/rewrite-target: / }
spec:
  ingressClassName: nginx
  rules: [{ host: theirs.example }]
EOF
    fail "an Ingress of another class was refused"
pass "an Ingress that translates is admitted, and one of another class, however it is"
