#!/usr/bin/env bash
# What the control plane serves, kept across its replicas' restarts (docs/04 §2, #474): the
# replicas share what translation cannot read back from the objects, so that a restarted or
# upgraded control plane serves what it served before, a refused edit's last accepted
# version among it.
#
#   kind/served.sh 1.37          make the cluster, run every check, delete the cluster
#   KEEP=1 kind/served.sh 1.37   the same, the cluster left for a look
#
# The binaries are built and installed as kind/operator.sh does it. ControlPlane `edge` runs
# two replicas; DataPlane `web` limits locally, and serves Ingress `shop`. Then:
#   - RateLimitPolicy `holder`, generous, holds the limit name `taken`; `shop`, made after
#     it, limits each client of the Ingress to 2 a minute: the data plane answers 429 once
#     a client is past it;
#   - `shop` edited to take the name `taken`, which `holder` holds, is refused, its last
#     accepted version applying: still 429;
#   - the controller rolled, a pod at a time, as an upgrade does: each new pod ready only
#     once it holds the leader's snapshot, the last old one's lease taken by a new one,
#     which takes the newest; the data plane's pods rolled after, their configs all from the
#     new replicas: still 429, the edit still refused, though no replica that saw `shop`'s
#     first version runs. Without the snapshot, the new replicas would apply no version of
#     `shop`, and every request would be answered;
#   - the leader's pod deleted, as a crash: the other replica leads from what it followed,
#     the pod made in its place follows it; the data plane's pods rolled again: still 429;
#   - AuthPolicy `account` asks a token of Ingress `account` of an issuer whose key set it
#     holds: a request with none is answered 401 `WWW-Authenticate: Bearer`, one with a
#     token of another key 401 `invalid_token`, and one with a token the issuer signed is
#     served, the policy's status accepting it;
#   - an issuer in the cluster, nginx serving its key set from a ConfigMap over plain http,
#     PlatformDefaults `default` listing its host and allowing plain http: `account`
#     trusting it beside the first, its key set fetched by the control plane, a token it
#     signed is served; the list narrowed, its host left off, its tokens are answered 503
#     and the policy's status says RefNotPermitted, the first issuer's tokens still served;
#   - AuthPolicy `keyed` asks Ingress `keyed` an API key of Secret `keys`, labelled as
#     holding API keys, and `staff` asks Ingress `staff` a user of Secret `staff`, labelled
#     as holding users: none, or a key no caller holds, is answered 401 `WWW-Authenticate:
#     Key`, and a key acme holds is served; none, or a wrong password, is answered 401
#     `Basic realm="staff"`, and ann's is served; both policies accepted. A key added to the
#     Secret is served from the next config; the Secret's label taken off, its policy
#     answers 500, its status saying InvalidCredentials;
#   - `edgerush tap`, run in the data plane's pod with `kubectl exec`, asked for Ingress
#     `keyed`'s requests, is shown one its AuthPolicy refuses, with its route, status and
#     headers, the key hidden, and none of another Ingress's; asked to show the key's header
#     it is refused; and the tap of a watcher whose `kubectl` is killed is over by the end of
#     its time;
#   - RoutePolicy `packed` compresses Ingress `packed`'s answers: 3,000 bytes of text are
#     answered in gzip and in zstd to a client that takes each, the same bytes once
#     decompressed, and as they are to one that takes neither, the policy accepted;
#   - AccessPolicy `office` allows Ingress `packed` to addresses this client has none of: its
#     requests are answered 403, the policy accepted; its allow
#     widened to every address, they are served; and this client's address denied beside it,
#     they are answered 403 again, and served once the policy is gone.
#
# Linux only (kind, docker); on Ubuntu 26.04 as the laptop is.
set -euo pipefail

cd "$(dirname "$0")/.."

# What the image is: this host's distribution, the binary built on it.
BASE="ubuntu:26.04@sha256:c098726dd9b9733f3e885f8de0ef375206a311b0a317eadc40d347b1115fb944"
# agnhost's netexec, the backend: it answers /hostname with its pod's name.
AGNHOST="registry.k8s.io/e2e-test-images/agnhost:2.56@sha256:352a050380078cb2a1c246357a0dfa2fcf243ee416b92ff28b44a01d1b4b0294"
# nginx, the issuer in the cluster: it serves a key set from a ConfigMap.
NGINX="nginx:1.29-alpine@sha256:5616878291a2eed594aee8db4dade5878cf7edcb475e59193904b198d9b830de"

version=${1:?usage: kind/served.sh <Kubernetes version>}
name="edgerush-${version//./-}"
kubeconfig=$(kind/cluster.sh up "$version")
export KUBECONFIG="$kubeconfig"
k() { kubectl --kubeconfig "$kubeconfig" "$@"; }
forward_pid=
finish() {
    [ -n "$forward_pid" ] && kill "$forward_pid" 2>/dev/null || true
    if [ "${KEEP:-}" != 1 ]; then kind/cluster.sh down "$version" >/dev/null; fi
}
trap finish EXIT

pass() { echo "PASS: $*"; }
# What the controllers last said, with the failure, for a look.
fail() {
    echo "FAIL: $*"
    for pod in $(k -n edge get pods -l app.kubernetes.io/component=controller -o name 2>/dev/null); do
        echo "-- $pod's last lines:"
        k -n edge logs "$pod" --tail=30 2>&1 | sed 's/^/   /'
    done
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

echo "== the backend, and a control plane of two replicas"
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
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata: { name: shop, namespace: edge }
spec:
  ingressClassName: edge.web
  rules:
    - host: shop.example
      http:
        paths:
          - path: /
            pathType: Prefix
            backend: { service: { name: shop, port: { name: http } } }
---
apiVersion: gateway.edgerush.dev/v1alpha1
kind: ControlPlane
metadata: { name: edge, namespace: edge }
spec:
  replicas: 2
  webhook: { enabled: false }
---
apiVersion: gateway.edgerush.dev/v1alpha1
kind: DataPlane
metadata: { name: web, namespace: edge }
spec:
  controlPlaneRef: { name: edge }
  ingress: { httpPort: 80, httpsPort: 443 }
  rateLimiting: { mode: Local }
EOF
condition_is controlplane/edge edge Programmed "True Programmed" 180 ||
    fail "ControlPlane edge not programmed: $(condition controlplane/edge edge Programmed)"
k -n edge rollout status deploy/edgerush-controller-edge --timeout=180s >/dev/null ||
    fail "the controller's two replicas never were ready"
k -n edge rollout status deploy/shop --timeout=120s >/dev/null
k -n edge rollout status deploy/edgerush-proxy-web --timeout=180s >/dev/null ||
    fail "the data plane never ran"

port=18080
forward() {
    [ -n "$forward_pid" ] && kill "$forward_pid" 2>/dev/null || true
    port=$((port + 1))
    k -n edge port-forward deploy/edgerush-proxy-web "$port:80" >/dev/null 2>&1 &
    forward_pid=$!
}
status() { curl -s -o /dev/null -w '%{http_code}' -H "host: shop.example" "http://127.0.0.1:$port/hostname"; }
# Whether the data plane is served at all, through a forward made afresh if need be.
served() {
    for _ in $(seq 1 12); do
        forward
        until_true '[ "$(status)" = 200 ] || [ "$(status)" = 429 ]' 10 && return 0
    done
    return 1
}
# Whether a client past its limit is answered 429: of eight requests in a row, one is.
limited() {
    for _ in $(seq 1 8); do
        [ "$(status)" = 429 ] && return 0
    done
    return 1
}
served || fail "the Ingress is not served through the data plane: $(status)"
pass "a control plane of two replicas serves the Ingress"

echo "== a limit, and an edit of it refused"
limit() {
    k apply -f - >/dev/null <<EOF
apiVersion: gateway.edgerush.dev/v1alpha1
kind: RateLimitPolicy
metadata: { name: $1, namespace: edge }
spec:
  targetRefs: [{ group: networking.k8s.io, kind: Ingress, name: shop }]
  limits: [{ name: $2, key: Client, model: { bucket: { rate: "$3", burst: $4 } } }]
EOF
}
limit holder taken 1000/s 1000
until_true 'k -n edge get ratelimitpolicy holder' 30
sleep 2
limit shop per-client 2/min 2
until_true 'limited' 60 || fail "the policy's limit never applies: $(status)"
pass "RateLimitPolicy shop limits each client to 2 a minute"
limit shop taken 2/min 2
until_true '[ "$(k -n edge get ratelimitpolicy shop -o jsonpath="{.status.ancestors[0].conditions[?(@.type==\"Accepted\")].status}")" = False ]' 60 ||
    fail "the edit taking a name RateLimitPolicy holder holds is not refused: $(k -n edge get ratelimitpolicy shop -o jsonpath='{.status}')"
limited || fail "the refused edit's last accepted version does not apply"
pass "shop's edit, taking the name holder holds, is refused, its last accepted version applying"

# The data plane's pods made again: each config they run is the new replicas'.
roll_data_plane() {
    k -n edge rollout restart deploy/edgerush-proxy-web >/dev/null
    k -n edge rollout status deploy/edgerush-proxy-web --timeout=180s >/dev/null ||
        fail "the data plane's pods never rolled"
    served || fail "the Ingress is not served once the data plane's pods rolled: $(status)"
}
controller_pods() {
    k -n edge get pods -l app.kubernetes.io/component=controller \
        --field-selector=status.phase=Running -o jsonpath='{.items[*].metadata.name}'
}

echo "== the controller rolled, as an upgrade"
before=$(controller_pods)
k -n edge rollout restart deploy/edgerush-controller-edge >/dev/null
k -n edge rollout status deploy/edgerush-controller-edge --timeout=300s >/dev/null ||
    fail "the controller never rolled: a new replica never held a snapshot"
until_true '[ "$(k -n edge get deploy edgerush-controller-edge -o jsonpath="{.status.replicas}")" = 2 ]' 120 ||
    fail "the old replicas never went"
for pod in $before; do
    until_true "! k -n edge get pod $pod" 120 || fail "old replica $pod never went"
done
roll_data_plane
until_true 'limited' 30 ||
    fail "rolled, the control plane no longer applies shop's last accepted version: $(status)"
pass "the controller rolled, no replica of before running, shop's last accepted version still applies"

echo "== the leader's pod deleted, as a crash"
# The pod the Lease names its holder.
holder() {
    local held
    held=$(k -n edge get lease edgerush-controller-edge -o jsonpath='{.spec.holderIdentity}')
    echo "${held%%_*}"
}
# Whether the Lease names a replica that runs: one gone holds it until it expires, as the
# last old one did through the roll.
held_by_one_running() { [ -n "$(holder)" ] && [[ " $(controller_pods) " == *" $(holder) "* ]]; }
until_true held_by_one_running 60 || fail "the Lease never names a replica that runs: $(holder)"
leader=$(holder)
k -n edge delete pod "$leader" --wait=false >/dev/null
until_true "held_by_one_running && [ \"\$(holder)\" != $leader ]" 120 ||
    fail "no other replica took the lease from $leader: $(holder)"
k -n edge rollout status deploy/edgerush-controller-edge --timeout=180s >/dev/null ||
    fail "the replica made in $leader's place never held a snapshot"
roll_data_plane
until_true 'limited' 30 ||
    fail "the leader gone, the control plane no longer applies shop's last accepted version: $(status)"
pass "the leader's pod deleted, the others lead and follow on, shop's last accepted version still applies"

echo "== a token asked of an Ingress"
keys=$(mktemp -d)
b64url() { base64 -w0 | tr '+/' '-_' | tr -d '='; }
# `key <name>`: a new RSA key pair, `$keys/<name>.pem`.
key() { openssl genrsa -out "$keys/$1.pem" 2048 2>/dev/null; }
# `modulus <name>`: its public modulus, base64url.
modulus() {
    openssl rsa -in "$keys/$1.pem" -noout -modulus | cut -d= -f2 |
        python3 -c 'import sys; sys.stdout.buffer.write(bytes.fromhex(sys.stdin.read().strip()))' | b64url
}
# `token <name> [issuer]`: a token of `issuer`, https://idp.example/ unless given, for
# `account`, for an hour, signed by key `<name>`.
token() {
    local signed
    signed="$(printf '{"alg":"RS256","kid":"k1","typ":"JWT"}' | b64url).$(printf '{"iss":"%s","aud":"account","exp":%d}' "${2:-https://idp.example/}" $(($(date +%s) + 3600)) | b64url)"
    printf '%s.%s' "$signed" "$(printf '%s' "$signed" | openssl dgst -sha256 -sign "$keys/$1.pem" -binary | b64url)"
}
key issuer
key other
jwks="{\"keys\":[{\"kty\":\"RSA\",\"kid\":\"k1\",\"alg\":\"RS256\",\"use\":\"sig\",\"n\":\"$(modulus issuer)\",\"e\":\"AQAB\"}]}"
k apply -f - >/dev/null <<EOF
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata: { name: account, namespace: edge }
spec:
  ingressClassName: edge.web
  rules:
    - host: account.example
      http:
        paths:
          - path: /
            pathType: Prefix
            backend: { service: { name: shop, port: { name: http } } }
---
apiVersion: gateway.edgerush.dev/v1alpha1
kind: AuthPolicy
metadata: { name: account, namespace: edge }
spec:
  targetRefs: [{ group: networking.k8s.io, kind: Ingress, name: account }]
  jwt:
    issuers:
      - issuer: https://idp.example/
        audiences: [account]
        jwks: { inline: '$jwks' }
EOF
# `asked [token]`: the status and WWW-Authenticate of a request to Ingress account, with
# `token` if given.
asked() {
    curl -s -o /dev/null -D - -H "host: account.example" ${1:+-H "authorization: Bearer $1"} \
        "http://127.0.0.1:$port/hostname" |
        awk 'NR == 1 { status = $2 } tolower($1) == "www-authenticate:" { sub(/\r$/, ""); $1 = ""; challenge = substr($0, 2) } END { print status " " challenge }'
}
until_true '[ "$(asked)" = "401 Bearer" ]' 60 ||
    fail "a request without a token is not answered 401 Bearer: $(asked)"
pass "a request to Ingress account without a token is answered 401, WWW-Authenticate: Bearer"
[ "$(asked "$(token other)")" = '401 Bearer error="invalid_token"' ] ||
    fail "a token of another key is not answered 401 invalid_token: $(asked "$(token other)")"
pass "a token of another key is answered 401 invalid_token"
[ "$(asked "$(token issuer)")" = "200 " ] ||
    fail "a token the issuer signed is not served: $(asked "$(token issuer)")"
until_true '[ "$(k -n edge get authpolicy account -o jsonpath="{.status.ancestors[0].conditions[?(@.type==\"Accepted\")].status}")" = True ]' 60 ||
    fail "AuthPolicy account's status does not accept it: $(k -n edge get authpolicy account -o jsonpath='{.status}')"
pass "a token the issuer signed is served, and AuthPolicy account's status accepts it"

echo "== a key set fetched from an issuer in the cluster, over plain http"
key fetched
fetched_jwks="{\"keys\":[{\"kty\":\"RSA\",\"kid\":\"k1\",\"alg\":\"RS256\",\"use\":\"sig\",\"n\":\"$(modulus fetched)\",\"e\":\"AQAB\"}]}"
k create namespace auth >/dev/null
k -n auth create configmap keys --from-literal=certs="$fetched_jwks" >/dev/null
k apply -f - >/dev/null <<EOF
apiVersion: apps/v1
kind: Deployment
metadata: { name: issuer, namespace: auth }
spec:
  replicas: 1
  selector: { matchLabels: { app: issuer } }
  template:
    metadata: { labels: { app: issuer } }
    spec:
      containers:
        - name: nginx
          image: $NGINX
          ports: [{ name: http, containerPort: 80 }]
          volumeMounts: [{ name: keys, mountPath: /usr/share/nginx/html }]
          readinessProbe: { httpGet: { path: /certs, port: 80 }, periodSeconds: 1 }
      volumes: [{ name: keys, configMap: { name: keys } }]
---
apiVersion: v1
kind: Service
metadata: { name: issuer, namespace: auth }
spec:
  selector: { app: issuer }
  ports: [{ name: http, port: 80, targetPort: http }]
---
apiVersion: gateway.edgerush.dev/v1alpha1
kind: PlatformDefaults
metadata: { name: default }
spec:
  keyFetch: { hosts: [issuer.auth.svc], plainHttp: Allow }
EOF
k -n auth rollout status deploy/issuer --timeout=120s >/dev/null || fail "the issuer in the cluster never ran"
in_cluster=http://issuer.auth.svc/realms/shop
# AuthPolicy account, trusting the issuer in the cluster beside the first.
two_issuers() {
    cat <<EOF
apiVersion: gateway.edgerush.dev/v1alpha1
kind: AuthPolicy
metadata: { name: account, namespace: edge }
spec:
  targetRefs: [{ group: networking.k8s.io, kind: Ingress, name: account }]
  jwt:
    issuers:
      - issuer: https://idp.example/
        audiences: [account]
        jwks: { inline: '$jwks' }
      - issuer: $in_cluster
        audiences: [account]
        jwks: { uri: http://issuer.auth.svc/certs, plainHttp: Allow }
EOF
}
# Refused by the webhook until it has seen the PlatformDefaults, which allow plain http.
until_true 'two_issuers | k apply -f -' 60 ||
    fail "AuthPolicy account, trusting the issuer in the cluster, is refused: $(two_issuers | k apply -f - 2>&1)"
until_true '[ "$(asked "$(token fetched "$in_cluster")")" = "200 " ]' 60 ||
    fail "a token the issuer in the cluster signed is not served: $(asked "$(token fetched "$in_cluster")")"
[ "$(asked "$(token issuer)")" = "200 " ] ||
    fail "beside the issuer in the cluster, the first issuer's tokens are not served: $(asked "$(token issuer)")"
pass "a token the issuer in the cluster signed is served, its key set fetched over plain http as PlatformDefaults allows"

echo "== the platform's list narrowed"
k patch platformdefaults default --type merge -p '{"spec":{"keyFetch":{"hosts":["elsewhere.auth.svc"]}}}' >/dev/null
until_true '[ "$(asked "$(token fetched "$in_cluster")")" = "503 " ]' 60 ||
    fail "the list narrowed, a token the issuer in the cluster signed is not answered 503: $(asked "$(token fetched "$in_cluster")")"
[ "$(asked "$(token issuer)")" = "200 " ] ||
    fail "the list narrowed, the first issuer's tokens are not served: $(asked "$(token issuer)")"
resolved() {
    k -n edge get authpolicy account -o jsonpath='{.status.ancestors[0].conditions[?(@.type=="ResolvedRefs")].reason}'
}
until_true '[ "$(resolved)" = RefNotPermitted ]' 60 ||
    fail "the list narrowed, AuthPolicy account's status does not say RefNotPermitted: $(k -n edge get authpolicy account -o jsonpath='{.status}')"
pass "the list narrowed, the issuer in the cluster's tokens are answered 503 and AuthPolicy account's status says RefNotPermitted; the first issuer's still served"
rm -rf "$keys"

echo "== API keys and users of labelled Secrets"
k apply -f - >/dev/null <<'EOF'
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata: { name: keyed, namespace: edge }
spec:
  ingressClassName: edge.web
  rules:
    - host: keyed.example
      http:
        paths:
          - { path: /, pathType: Prefix, backend: { service: { name: shop, port: { name: http } } } }
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata: { name: staff, namespace: edge }
spec:
  ingressClassName: edge.web
  rules:
    - host: staff.example
      http:
        paths:
          - { path: /, pathType: Prefix, backend: { service: { name: shop, port: { name: http } } } }
---
apiVersion: v1
kind: Secret
metadata:
  name: keys
  namespace: edge
  labels: { gateway.edgerush.dev/credentials: api-keys }
stringData:
  acme: acme-key-0123456789
---
apiVersion: v1
kind: Secret
metadata:
  name: staff
  namespace: edge
  labels: { gateway.edgerush.dev/credentials: users }
stringData:
  # `Hello world!` under the salt `saltstring`, by `openssl passwd -5`.
  auth: 'ann:$5$saltstring$5B8vYYiY.CVt1RlTTf8KbXBH3hsxY/GNooZaBBGWEc5'
---
apiVersion: gateway.edgerush.dev/v1alpha1
kind: AuthPolicy
metadata: { name: keyed, namespace: edge }
spec:
  targetRefs: [{ group: networking.k8s.io, kind: Ingress, name: keyed }]
  apiKey: { header: x-api-key, secretRef: { name: keys } }
---
apiVersion: gateway.edgerush.dev/v1alpha1
kind: AuthPolicy
metadata: { name: staff, namespace: edge }
spec:
  targetRefs: [{ group: networking.k8s.io, kind: Ingress, name: staff }]
  basic: { realm: staff, secretRef: { name: staff } }
EOF
# `answered <host> [curl arguments]`: the status and WWW-Authenticate of a request to
# `host`, with the arguments given.
answered() {
    local host=$1
    shift
    curl -s -o /dev/null -D - -H "host: $host" "$@" "http://127.0.0.1:$port/hostname" |
        awk 'NR == 1 { status = $2 } tolower($1) == "www-authenticate:" { sub(/\r$/, ""); $1 = ""; challenge = substr($0, 2) } END { print status " " challenge }'
}
until_true '[ "$(answered keyed.example)" = "401 Key" ]' 60 ||
    fail "a request to Ingress keyed without a key is not answered 401 Key: $(answered keyed.example)"
[ "$(answered keyed.example -H 'x-api-key: wrong-key-0123456789')" = "401 Key" ] ||
    fail "a key no caller holds is not answered 401 Key: $(answered keyed.example -H 'x-api-key: wrong-key-0123456789')"
[ "$(answered keyed.example -H 'x-api-key: acme-key-0123456789')" = "200 " ] ||
    fail "a key acme holds is not served: $(answered keyed.example -H 'x-api-key: acme-key-0123456789')"
pass "a key acme holds is served; none, or one no caller holds, is answered 401, WWW-Authenticate: Key"
challenge='401 Basic realm="staff", charset="UTF-8"'
until_true '[ "$(answered staff.example)" = "$challenge" ]' 60 ||
    fail "a request to Ingress staff without a user is not answered $challenge: $(answered staff.example)"
[ "$(answered staff.example -u 'ann:wrong')" = "$challenge" ] ||
    fail "a wrong password is not answered $challenge: $(answered staff.example -u 'ann:wrong')"
[ "$(answered staff.example -u 'ann:Hello world!')" = "200 " ] ||
    fail "ann's password is not served: $(answered staff.example -u 'ann:Hello world!')"
pass "ann's password is served; none, or a wrong one, is answered $challenge"

echo "== requests tapped"
# `tap <arguments>`: edgerush tap in the data plane's pod.
tap() { k -n edge exec deploy/edgerush-proxy-web -- edgerush tap "$@"; }
proxy_said() { k -n edge logs deploy/edgerush-proxy-web | grep -c "$1" || true; }
seen=$(mktemp)
attached=$(proxy_said "^a tap was attached")
ended=$(proxy_said "^a tap ended")
# kubectl itself, by no function, whose shell would be what is killed below.
kubectl --kubeconfig "$kubeconfig" -n edge exec deploy/edgerush-proxy-web -- \
    edgerush tap --route ingress/edge/keyed --json --for 20s >"$seen" 2>&1 &
tapping=$!
until_true '[ "$(proxy_said "^a tap was attached")" -gt "$attached" ]' 20 ||
    fail "no tap was attached: $(cat "$seen")"
answered staff.example >/dev/null
answered keyed.example -H 'x-api-key: wrong-key-0123456789' >/dev/null
until_true '[ -s "$seen" ]' 10 || fail "the tap is shown nothing"
[ "$(wc -l <"$seen")" = 1 ] || fail "the tap is not shown the one request alone: $(cat "$seen")"
python3 - "$seen" <<'EOF' || fail "the tap does not show the request as it was: $(cat "$seen")"
import json, sys
line = json.load(open(sys.argv[1]))
assert line["route"].startswith("ingress/edge/keyed/"), line["route"]
assert line["status"] == 401, line["status"]
sent = {field["name"]: field for field in line["request_headers"]}
assert sent["x-api-key"] == {"name": "x-api-key", "bytes": 20}, sent
assert sent["host"]["value"] == "keyed.example", sent
got = {field["name"] for field in line["response_headers"]}
assert "www-authenticate" in got, got
EOF
# As a watcher whose machine went: its kubectl gone, with no word to the pod.
[ "$(cat "/proc/$tapping/comm")" = kubectl ] || fail "what is to be killed is not kubectl"
kill -9 "$tapping"
wait "$tapping" 2>/dev/null || true
until_true '[ "$(proxy_said "^a tap ended")" -gt "$ended" ]' 30 ||
    fail "the tap of a watcher that vanished goes on past its time"
why=$(k -n edge logs deploy/edgerush-proxy-web | grep "^a tap ended" | tail -1)
if refused=$(tap --show-header X-Api-Key --for 1s 2>&1); then
    fail "a tap asking for the API key's header is not refused: $refused"
fi
grep -q "X-Api-Key carries credentials" <<<"$refused" || fail "refused for another reason: $refused"
rm -f "$seen"
pass "edgerush tap shows a refused request of Ingress keyed, its key hidden, and is over once its watcher vanished ($why)"

# `said <policy> <type>`: the status and reason of condition `type` of AuthPolicy `policy`.
said() {
    k -n edge get authpolicy "$1" -o jsonpath="{.status.ancestors[0].conditions[?(@.type==\"$2\")].status} {.status.ancestors[0].conditions[?(@.type==\"$2\")].reason}"
}
for policy in keyed staff; do
    until_true '[ "$(said '"$policy"' Accepted)" = "True Accepted" ]' 60 ||
        fail "AuthPolicy $policy's status does not accept it: $(k -n edge get authpolicy "$policy" -o jsonpath='{.status}')"
done
pass "AuthPolicies keyed and staff are accepted"

echo "== a key added to Secret keys; its label taken off"
k -n edge patch secret keys --type merge -p '{"stringData":{"partner":"partner-key-0123456789"}}' >/dev/null
until_true '[ "$(answered keyed.example -H "x-api-key: partner-key-0123456789")" = "200 " ]' 60 ||
    fail "a key added to Secret keys is not served: $(answered keyed.example -H 'x-api-key: partner-key-0123456789')"
pass "a key added to Secret keys is served"
k -n edge label secret keys gateway.edgerush.dev/credentials- >/dev/null
until_true '[ "$(answered keyed.example -H "x-api-key: acme-key-0123456789")" = "500 " ]' 60 ||
    fail "Secret keys unlabelled, a key acme held is not answered 500: $(answered keyed.example -H 'x-api-key: acme-key-0123456789')"
until_true '[ "$(said keyed ResolvedRefs)" = "False InvalidCredentials" ]' 60 ||
    fail "Secret keys unlabelled, AuthPolicy keyed's status does not say InvalidCredentials: $(k -n edge get authpolicy keyed -o jsonpath='{.status}')"
pass "Secret keys unlabelled, Ingress keyed answers 500 and AuthPolicy keyed's status says InvalidCredentials"

echo "== answers compressed under a RoutePolicy"
k apply -f - >/dev/null <<EOF
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata: { name: packed, namespace: edge }
spec:
  ingressClassName: edge.web
  rules:
    - host: packed.example
      http:
        paths:
          - path: /
            pathType: Prefix
            backend: { service: { name: shop, port: { name: http } } }
---
apiVersion: gateway.edgerush.dev/v1alpha1
kind: RoutePolicy
metadata: { name: packed, namespace: edge }
spec:
  targetRefs: [{ group: networking.k8s.io, kind: Ingress, name: packed }]
  compression: {}
EOF
answer=$(mktemp)
text=$(printf 'compress me %.0s' $(seq 250) | tr ' ' -)
# `packed <coding>`: the Content-Encoding of an answer to a client that takes `coding`, its
# body kept in $answer.
packed() {
    curl -s -o "$answer" -D - -H "host: packed.example" -H "accept-encoding: $1" \
        "http://127.0.0.1:$port/echo?msg=$text" |
        awk 'tolower($1) == "content-encoding:" { sub(/\r$/, ""); print $2 }'
}
until_true '[ "$(packed gzip)" = gzip ]' 60 ||
    fail "an answer under RoutePolicy packed is not compressed: $(k -n edge get routepolicy packed -o jsonpath='{.status}')"
[ "$(gunzip -c <"$answer")" = "$text" ] || fail "the answer in gzip is not what the backend sent"
[ "$(packed zstd)" = zstd ] || fail "a client that takes zstd is not answered in it: $(packed zstd)"
[ "$(head -c 4 "$answer" | od -An -tx1 | tr -d ' ')" = 28b52ffd ] || fail "the answer in zstd is not zstd"
[ -z "$(packed identity)" ] && [ "$(cat "$answer")" = "$text" ] ||
    fail "a client that takes no coding is not answered as the backend sent it"
until_true '[ "$(k -n edge get routepolicy packed -o jsonpath="{.status.ancestors[0].conditions[?(@.type==\"Accepted\")].status}")" = True ]' 60 ||
    fail "RoutePolicy packed's status does not accept it: $(k -n edge get routepolicy packed -o jsonpath='{.status}')"
pass "answers of Ingress packed are compressed in gzip and zstd as RoutePolicy packed says, and its status accepts it"
rm -f "$answer"

echo "== clients let through by address under an AccessPolicy"
# `office <lists>`: AccessPolicy `office` on Ingress `packed`, of these lists.
office() {
    k apply -f - >/dev/null <<EOF
apiVersion: gateway.edgerush.dev/v1alpha1
kind: AccessPolicy
metadata: { name: office, namespace: edge }
spec:
  targetRefs: [{ group: networking.k8s.io, kind: Ingress, name: packed }]
$1
EOF
}
# `reached <host>`: the status this client is answered with.
reached() { curl -s -o /dev/null -w '%{http_code}' -H "host: $1" "http://127.0.0.1:$port/hostname"; }
[ "$(reached packed.example)" = 200 ] || fail "Ingress packed is not served before its AccessPolicy"
office '  allow: [192.0.2.0/24]'
until_true '[ "$(reached packed.example)" = 403 ]' 60 ||
    fail "a client outside AccessPolicy office's allow is answered $(reached packed.example): $(k -n edge get accesspolicy office -o jsonpath='{.status}')"
until_true '[ "$(k -n edge get accesspolicy office -o jsonpath="{.status.ancestors[0].conditions[?(@.type==\"Accepted\")].status}")" = True ]' 60 ||
    fail "AccessPolicy office's status does not accept it: $(k -n edge get accesspolicy office -o jsonpath='{.status}')"
office "  allow: [0.0.0.0/0, '::/0']"
until_true '[ "$(reached packed.example)" = 200 ]' 60 ||
    fail "a client AccessPolicy office allows is answered $(reached packed.example)"
office "  allow: [0.0.0.0/0, '::/0']
  deny: [0.0.0.0/0, '::/0']"
until_true '[ "$(reached packed.example)" = 403 ]' 60 ||
    fail "a client AccessPolicy office denies is answered $(reached packed.example)"
k -n edge delete accesspolicy office >/dev/null
until_true '[ "$(reached packed.example)" = 200 ]' 60 ||
    fail "Ingress packed is answered $(reached packed.example) with its AccessPolicy gone"
pass "clients reach Ingress packed by address, as AccessPolicy office allows and denies them, and its status accepts it"
