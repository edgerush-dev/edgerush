#!/usr/bin/env bash
# What the install ships, judged by a real API server in a kind cluster (docs/05 §1, §2;
# docs/10): the ControlPlane, DataPlane, PlatformDefaults, RateLimitPolicy, AuthPolicy,
# RoutePolicy, AccessPolicy, TrafficPolicy and Filter CRDs, the five ClusterRoles and the admission policies, on a control plane's Services, on what it writes beyond its own
# namespace, on generated DataPlanes, on a DataPlane's, a Gateway-first entry's and a rate-limiting
# service's key cap and on requests above their limits, applied as a user would; beside Gateway API's CRDs, which the golden cases' Gateways need.
#
#   kind/planes.sh 1.37          make the cluster, run every check, delete the cluster
#   KEEP=1 kind/planes.sh 1.37   the same, the cluster left for a look
#
# Then:
#   - a ControlPlane and DataPlanes of each kind (Ingress, Gateway API, both) are admitted,
#     and so is every golden case's resource of crates/planes, and DataPlanes limiting
#     locally under a limit of each model and limits of no key, with rate limiting disabled, synchronously, and
#     asynchronously of every default and of each setting, and one traced, of every default
#     and of every field; a ControlPlane's rate-limiting
#     service of every default, which are three pods, 256 shards and two copies, of every
#     field, and, dropped, declared again of other shards; and RateLimitPolicies on each
#     level, whole and by section, of limits, of ignore alone, of both, of either beside
#     the other empty, and of ["*"];
#   - a data plane's pods, as a golden case's proxy Deployment states them, are admitted,
#     and within Pod Security's restricted level, the sysctls they set among it;
#   - each resource the CRDs' schema and CEL rules are to refuse is refused, and says why:
#     a name that is no DNS label or too long for its Service's, a watch scope's selector
#     without Selector or Selector without one, no replicas, a DataPlane with neither
#     ingress nor gateway, a gateway of no listener or of one the Gateway would refuse,
#     Ingress short of a port, with one port twice or on the pods' health port, a drain
#     delay below 0 or past 300 seconds, max below min, one port's settings
#     given twice, an enumerated value written in another case, a file access log of no
#     path, a LoadBalancer's fields on another type, and, on an update, a LoadBalancer's
#     class changed; a rate-limiting service of no pods, of no shards or more than a pod
#     takes, of fewer than no copies, whose keys may take nothing, or whose key cap is more
#     than half its memory limit, in any of the ways a limit is written, or asking for more
#     of a resource than its limit of it (by an admission policy), or for a resource but
#     cpu, memory and ephemeral-storage, or less than none of one, and, on an update,
#     its shards changed or left to their default; a PlatformDefaults not named default,
#     an allowance of a selector of no requirement, for ControlPlanes or for what they
#     watch, with a selector where it takes none or none where it takes one, of a scope it
#     cannot allow, or of an operator Kubernetes does not have; a Gateway-first entry
#     requesting more of a resource than its limit of it (by an admission policy), or a
#     resource but cpu, memory and ephemeral-storage, or less than none of one, or of a
#     bound on keys that, with half as much again, its memory limit cannot hold, however
#     the limit is written (by another); a DataPlane naming a
#     Gateway beside a gateway or ingress of its own; a Gateway-first entry holding
#     ingress, or two entries of one class; a key fetch's host in upper case, of a port,
#     its wildcard not leftmost or alone, a host twice or more than 64, or plain http of a
#     value other than Allow; tracing of no rate, of one over all, of callers' traces at a
#     rate over all or at any while they are ignored, or to a Service of no port; rate
#     limiting of a mode the DataPlane does not
#     take or of none, a bound on keys with it disabled or that, with half as much again,
#     its memory limit cannot hold (by an admission policy), a request of a resource above
#     its limit of it, however each is written (by another), a resource but cpu, memory
#     and ephemeral-storage, a name misspelt, huge pages or a device, or less than none of
#     one, however written, the synchronous mode without how
#     a request waits or that given in another mode, a wait without what decides an owner
#     unheard, that in lower case, or of no time, a reconnect after no timeout, a wait
#     without how pods are checked, checks of no interval, of no time, marking a pod down
#     by no miss or not saying how many, the asynchronous mode's settings in
#     another or a cycle of no time, a
#     limit of no model or of two, keyed by what it does not know, saying a status beside a
#     key or one of neither 429 nor 503, a rate or a
#     window of no unit, a rolling window of one slot, a method in lower case, a path
#     prefix that is no path, and two limits of one name; a RateLimitPolicy of no target or
#     of more than 16, of a kind it does not take or one of another group, of targets of
#     two levels, of a section on some alone, or naming one twice, naming an Ingress's
#     section, of neither a limit nor a name to ignore (either list may be empty), of "*"
#     beside a name, ignoring a name twice, or of a limit a DataPlane's rules would refuse;
#     an AuthPolicy of no target or of more than 16, of a kind it does not take or one of
#     another group, of targets of two levels, of a section on some alone, naming one
#     twice, naming a Gateway's or an Ingress's section, of none of jwt, apiKey, basic and
#     anonymous or of two, anonymous holding a field, an API key of no header, from
#     Authorization in any case or a header that is no field name, of no Secret or one
#     whose name is none, basic auth of no realm, an empty one, one of more than 128
#     characters or holding a double quote or a backslash, of no Secret, either holding a
#     field it does not know, of no issuer or more than 16, naming an issuer
#     twice, of an empty issuer, of no key set or an empty one, naming an audience twice,
#     or of more than 64 audiences, of a key set both inline and fetched or neither, or
#     fetched from a URL neither https nor http, over http without plainHttp Allow, naming
#     a user or a fragment, or that is no URL, or plainHttp of a value other than Allow, or
#     asking an external service beside anonymous, over gRPC of no grpc or over HTTP of no
#     http or of grpc, over another protocol, of no backendRef or a Service of no port, sent
#     more than 65,536 bytes of a body or less than none, waited for no time, of a path not
#     starting with / or ending with one or holding what a path may not, sent a header that is
#     no field name, one twice or 65, or holding a field it does not know;
#     and AuthPolicies on each level it takes, whole and by section, asking a token of 16
#     issuers, of a key set fetched, over https and over http allowed, asking an API key or a
#     user, kept or taken off, a realm of 128 characters, asking a service over HTTP, over
#     gRPC of another namespace, or beside a token and a client certificate, and asking none, are
#     admitted, and PlatformDefaults of a key fetch's list, exact and wildcard, and plain
#     http allowed;
#   - a RoutePolicy on each level it takes, whole and by section, of 16 targets, of every
#     default, of its own types and length, and disabled, is admitted; one of no target or
#     of more than 16, of a kind it does not take, of targets of two levels or named twice,
#     of a section on some alone or of an Ingress, or stating nothing is refused, and so is
#     its compression disabled beside another field, of no type, of more than 64, of one
#     that is no type in lower case, of gRPC's, of one twice, or of a length below 0;
#   - an AccessPolicy on each level it takes and on a route of each kind, of allow, of deny, of
#     1,024 ranges of each and of every address, is admitted; one of no target or of more than
#     16, of a kind it does not take, of targets of two levels or named twice, of a section on
#     some alone or of an object of no sections, of neither allow nor deny, of an empty list or
#     of more than 1,024 ranges, or of what is no range or not written as one is, is refused;
#   - a TrafficPolicy on one Service and on 16, its cookie of every default, of its own name
#     and path, for the browser's session, and Permanent with how long it lasts, is admitted;
#     one of no target or of more than 16, of a kind that is no Service, of a target named
#     twice, or stating nothing is refused, and so is its persistence of no cookie, by a
#     header, of a cookie whose name or path no cookie can have, Permanent with no time, of a
#     time and not Permanent, and of a time that is none, zero, in parts of a second or too
#     long; one of a hash by a header, a query parameter or the client, alone or beside
#     persistence, is admitted, and refused of no type or one it does not know, of a type
#     without what it reads or beside what another reads, and of a name none can have; one of
#     slow start is admitted, and refused of no window or one not above zero, and beside a
#     hash; one of a PROXY protocol header of version 1 or 2 is admitted, and refused of
#     none or another; one of a health check by HTTP, gRPC or TCP, alone or with everything
#     stated, is admitted, and refused of none of them or two, of a path that is none, of a
#     port, a threshold or a time out of range, and of a timeout past its interval; one of
#     protection, a bound alone or with a queue, alone or beside every other setting, is
#     admitted, and refused of no bound or one that is no whole number from 1, of a queue
#     without a size or a timeout above zero, and of a field mistyped;
#   - a Filter that bridges grpc-web, or of CORS, is admitted, and one of nothing, of both, of
#     a field it does not know, of a filter Gateway API has, or of an origin that is none, is
#     refused;
#   - a naming of the rate-limiting service's pods in a ControlPlane's status is read back
#     as it was written, a member id of 64 bits among it, and is refused of no generation,
#     of a member id that is no number or begins with a zero, or of no table;
#   - a control plane may not write loadBalancerIP or ExternalName, invent names or
#     request a Service type the platform did not grant. A controller binding is reserved;
#   - a Service holding externalIPs is refused written as a control plane's ServiceAccount,
#     and admitted written by another; one without them is admitted from either;
#   - beyond its own namespace, under the role bound there for a generated DataPlane, a
#     control plane's ServiceAccount writes a data plane's identity Secret, key secret and
#     Service labelled with its ControlPlane's name and namespace, and is refused one
#     unlabelled, one labelled as another's, another's Secret relabelled as its own, and,
#     labelled as its own, a ServiceAccount's token, an opaque Secret of an identity's name
#     or one of another name, a key secret that is not immutable or not opaque, and a
#     Service selecting another workload or nothing, named for other pods, or ExternalName;
#     in its own namespace, and for anyone else, the policy leaves them alone;
#   - a DataPlane naming a Gateway, or a ControlPlane of another namespace, is refused
#     written by anyone but the operator's ServiceAccount, one of its name in another
#     namespace among them, and admitted from the operator's. Only the operator may
#     change its spec or labels;
#   - a control plane's ServiceAccount adds Served to the status of a DataPlane of its own,
#     in its namespace or generated for it, and is refused Served on another control
#     plane's, and any change to the other conditions: Accepted changed or of another
#     generation, Programmed taken away, a condition of another type added; the operator
#     changes them as ever;
#   - where a control plane's role is bound, and in its own namespace, its ServiceAccount
#     creates an Event shaped as the leader writes one and may patch it, and the series of
#     a refresh is taken; where none of its roles is bound, it may not.
# Nothing is built: no image is needed. Each check says PASS or FAIL; the first FAIL ends
# the run with status 1. Nothing here reads or writes the user's own kubeconfig: every
# kubectl is given the cluster's.
set -euo pipefail

cd "$(dirname "$0")/.."

version=${1:?usage: kind/planes.sh <Kubernetes version>}
kubeconfig=$(kind/cluster.sh up "$version")
export KUBECONFIG="$kubeconfig"
k() { kubectl --kubeconfig "$kubeconfig" "$@"; }
finish() {
    if [ "${KEEP:-}" != 1 ]; then kind/cluster.sh down "$version" >/dev/null; fi
}
trap finish EXIT

pass() { echo "PASS: $*"; }
fail() {
    echo "FAIL: $*"
    exit 1
}

install=crates/planes/install
k create -f crates/gateway-api/crds/ >/dev/null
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
    crd/trafficpolicies.gateway.edgerush.dev crd/filters.gateway.edgerush.dev \
    crd/gateways.gateway.networking.k8s.io >/dev/null
k create namespace edge >/dev/null

# `admitted <what> <yaml>`: the object, applied as a dry run on the server, which judges it
# by every rule and admission policy, and stores nothing.
admitted() {
    local what=$1 yaml=$2 out
    if out=$(k apply --dry-run=server -f - <<<"$yaml" 2>&1); then
        pass "$what is admitted"
    else
        fail "$what is refused: $out"
    fi
}

# `refused <what> <why> <yaml>`: the same, refused, with `why` in what the server says.
refused() {
    local what=$1 why=$2 yaml=$3 out
    if out=$(k apply --dry-run=server -f - <<<"$yaml" 2>&1); then
        fail "$what is admitted"
    elif [[ $out != *"$why"* ]]; then
        fail "$what is refused, but not for \"$why\": $out"
    else
        pass "$what is refused: $why"
    fi
}

# `name <n>`: a DNS label of `n` characters, refused, where it is, for its length alone.
name() { printf 'p%.0s' $(seq "$1"); }
control_plane() {
    printf 'apiVersion: gateway.edgerush.dev/v1alpha1\nkind: ControlPlane\nmetadata: { name: %s, namespace: edge }\n%s\n' "$1" "${2:-}"
}
data_plane() {
    printf 'apiVersion: gateway.edgerush.dev/v1alpha1\nkind: DataPlane\nmetadata: { name: %s, namespace: edge }\nspec:\n  controlPlaneRef: { name: payments }\n%s\n' "$1" "$2"
}

# What is to be admitted.
admitted "a ControlPlane of every default" "$(control_plane payments)"
admitted "a ControlPlane of the longest name" "$(control_plane "$(name 38)")"
admitted "a ControlPlane watching what it selects" "$(control_plane payments 'spec:
  watch: { namespaces: { from: Selector, selector: { matchLabels: { team: payments } } } }
  replicas: 2
  authority: { secretRef: { name: payments-ca } }
  webhook: { enabled: false }')"
admitted "a DataPlane of Ingress" "$(data_plane public '  ingress: { httpPort: 80, httpsPort: 443 }')"
admitted "a DataPlane of the longest name" "$(data_plane "$(name 48)" '  ingress: { httpPort: 80, httpsPort: 443 }')"
admitted "a DataPlane of no drain delay" "$(data_plane public '  ingress: { httpPort: 80, httpsPort: 443 }
  drainDelaySeconds: 0')"
admitted "a DataPlane of the longest drain delay" "$(data_plane public '  ingress: { httpPort: 80, httpsPort: 443 }
  drainDelaySeconds: 300')"
admitted "a DataPlane of Gateway API" "$(data_plane api '  replicas: { min: 3, max: 20 }
  gateway:
    listeners:
      - { name: http, port: 80, protocol: HTTP }
      - { name: https, port: 443, protocol: HTTPS, hostname: "*.example.com", tls: { certificateRefs: [{ name: wildcard }] } }
    allowedListeners: { namespaces: { from: Same } }
    tls:
      frontend:
        default: {}
        perPort:
          - { port: 443, tls: { validation: { caCertificateRefs: [{ group: "", kind: ConfigMap, name: client-ca }] } } }
  ipFamily: Dual
  ports:
    - { port: 443, http3: { forceRetry: true }, proxyProtocol: { senders: [10.0.0.0/16] }, requestId: Pass, accessLog: { type: File, path: /var/log/edgerush.log } }
    - { port: 80, forwarding: { trustedProxies: [10.0.0.0/8], trustedOnlyHeaders: [X-Forwarded-*] }, pathParameters: Ignore, accessLog: { type: Stdout } }
  service: { type: LoadBalancer, loadBalancerClass: example.com/lb, loadBalancerSourceRanges: [203.0.113.0/24] }
  resources: { requests: { cpu: 1500m, memory: 1Gi } }')"
admitted "a DataPlane of both" "$(data_plane both '  gateway: { listeners: [{ name: http, port: 8080, protocol: HTTP }] }
  ingress: { httpPort: 80, httpsPort: 443 }
  service: { type: ClusterIP }')"

# The golden tests' resources (crates/planes/tests/golden), which the types read leniently,
# a field the CRD requires read as empty where it is left out: each is what a user may write.
for case in crates/planes/tests/golden/*/; do
    for namespace in $(sed -n 's/.*namespace: \([a-z0-9-]*\).*/\1/p' "$case/resource.yaml" | sort -u); do
        k get namespace "$namespace" >/dev/null 2>&1 || k create namespace "$namespace" >/dev/null
    done
    admitted "the golden case $(basename "$case")" "$(cat "$case/resource.yaml")"
done

# The data plane's pods as the operator writes them, a golden case's proxy Deployment put in
# a namespace held to Pod Security's restricted level: admitted, and nothing in it warned
# of, the sysctls the pod sets among it (05 §2). One function writes every data plane's
# pod, its security context and sysctls the same whatever the DataPlane, so one case judges
# them all. Pod Security refuses only pods; of a Deployment it warns.
k create namespace pod-security >/dev/null
k label namespace pod-security pod-security.kubernetes.io/enforce=restricted \
    pod-security.kubernetes.io/warn=restricted >/dev/null
documents=$(mktemp -d)
csplit -s -z -f "$documents/" crates/planes/tests/golden/a-data-plane-serving-ingress/objects.yaml \
    '/^---$/' '{*}'
deployment=$(sed 's/^  namespace: .*/  namespace: pod-security/' \
    "$(grep -lx 'kind: Deployment' "$documents"/*)")
rm -r "$documents"
out=$(k apply --dry-run=server -f - <<<"$deployment" 2>&1) || fail "a data plane's pods are refused: $out"
[[ $out != *PodSecurity* ]] || fail "a data plane's pods are beyond Pod Security's restricted level: $out"
pass "a data plane's pods are admitted, within Pod Security's restricted level"

# What the ControlPlane's rules refuse.
refused "a ControlPlane whose name is no DNS label" "must be a DNS label" "$(control_plane pay.ments)"
refused "a ControlPlane of a name too long for its Services'" "at most 38" "$(control_plane "$(name 39)")"
refused "a ControlPlane selecting without a selector" "selector must be given" "$(control_plane payments 'spec: { watch: { namespaces: { from: Selector } } }')"
refused "a ControlPlane of its own namespace with a selector" "selector must be given" "$(control_plane payments 'spec: { watch: { namespaces: { selector: { matchLabels: { a: b } } } } }')"
refused "a ControlPlane of no replicas" "spec.replicas" "$(control_plane payments 'spec: { replicas: 0 }')"
refused "a ControlPlane's authority naming no Secret" "spec.authority.secretRef" "$(control_plane payments 'spec: { authority: {} }')"

# A DataPlane's tracing: `tracing <fields>`, a DataPlane tracing to a collector with them.
tracing() {
    data_plane public "  ingress: { httpPort: 80, httpsPort: 443 }
  tracing: { provider: { backendRef: { name: otel, port: 4317 } }, $1 }"
}
admitted "tracing of every default" "$(tracing 'samplingRate: { numerator: 5 }')"
defaults=$(k apply --dry-run=server -o jsonpath='{.spec.tracing}' -f - <<<"$(tracing 'samplingRate: { numerator: 5 }')")
expected='{"parentBasedSampling":{"mode":"Enabled"},"provider":{"backendRef":{"group":"","kind":"Service","name":"otel","port":4317}},"samplingRate":{"denominator":100,"numerator":5}}'
[ "$defaults" = "$expected" ] || fail "tracing left to its defaults is $defaults"
pass "tracing left to its defaults does as callers say, a rate out of 100"
admitted "tracing of every field" "$(tracing 'samplingRate: { numerator: 0, denominator: 1 }, serviceName: shop.web, parentBasedSampling: { mode: Enabled, samplingRate: { numerator: 1, denominator: 3 } }')"
refused "tracing with no rate" "spec.tracing.samplingRate" "$(tracing 'serviceName: shop')"
refused "tracing of a rate over all" "less than or equal to denominator" "$(tracing 'samplingRate: { numerator: 101 }')"
refused "tracing of callers' traces over all" "less than or equal to denominator" "$(tracing 'samplingRate: { numerator: 1 }, parentBasedSampling: { samplingRate: { numerator: 2, denominator: 1 } }')"
refused "tracing callers' traces at a rate, with callers ignored" "for mode Enabled alone" "$(tracing 'samplingRate: { numerator: 1 }, parentBasedSampling: { mode: Disabled, samplingRate: { numerator: 1 } }')"
refused "tracing to a Service of no port" "Must have port" "$(data_plane public '  ingress: { httpPort: 80, httpsPort: 443 }
  tracing: { provider: { backendRef: { name: otel } }, samplingRate: { numerator: 1 } }')"

# A ControlPlane's rate-limiting service: `serving <service>`, a ControlPlane declaring it.
serving() { control_plane payments "spec: { rateLimiting: { service: $1 } }"; }
admitted "a rate-limiting service of every default" "$(serving '{}')"
defaults=$(k apply --dry-run=server -o jsonpath='{.spec.rateLimiting.service}' -f - <<<"$(serving '{}')")
[ "$defaults" = '{"copies":2,"forwarderDecides":true,"replicas":3,"shards":256}' ] \
    || fail "a rate-limiting service left to its defaults is $defaults"
pass "a rate-limiting service left to its defaults has three pods, 256 shards and two copies"
admitted "a rate-limiting service of every field" "$(serving '{ replicas: 5, resources: { requests: { cpu: "2" }, limits: { memory: 16Gi } }, shards: 1024, copies: 1, forwarderDecides: false, maxKeyBytes: 8589934592 }')"
refused "a rate-limiting service of no pods" "spec.rateLimiting.service.replicas" "$(serving '{ replicas: 0 }')"
refused "a rate-limiting service of no shards" "spec.rateLimiting.service.shards" "$(serving '{ shards: 0 }')"
refused "a rate-limiting service of more shards than a pod takes" "spec.rateLimiting.service.shards" "$(serving '{ shards: 4097 }')"
refused "a rate-limiting service of fewer than no copies" "spec.rateLimiting.service.copies" "$(serving '{ copies: -1 }')"
refused "a rate-limiting service whose keys may take nothing" "spec.rateLimiting.service.maxKeyBytes" "$(serving '{ maxKeyBytes: 0 }')"
# `service_capped <memory> <maxKeyBytes>`: a rate-limiting service of that memory limit and
# key cap. A cap must be at most half the limit (05 §1), as an admission policy has it: 512 Mi
# holds 268,435,456 bytes so, and no more. Waited for as the DataPlane's policy is, below.
service_capped() { serving "{ resources: { limits: { memory: $1 } }, maxKeyBytes: $2 }"; }
for _ in $(seq 30); do
    k apply --dry-run=server -f - <<<"$(service_capped 512Mi 268435457)" >/dev/null 2>&1 || break
    sleep 2
done
admitted "a service's bound on keys at half its memory limit" "$(service_capped 512Mi 268435456)"
admitted "a service's bound on keys with no memory limit" "$(serving '{ maxKeyBytes: 1099511627776 }')"
admitted "a service's bound on keys at half its memory limit, in bytes" "$(service_capped 536870912 268435456)"
refused "a service's bound on keys past half its memory limit" "at most half" "$(service_capped 512Mi 268435457)"
refused "a service's bound on keys past half its memory limit, in bytes" "at most half" "$(service_capped 536870912 268435457)"
refused "a service's bound on keys past half its memory limit, quoted bytes" "at most half" "$(service_capped '"536870912"' 268435457)"
# `service_sized <resources>`: a rate-limiting service whose pods have those resources. A
# request is at most its limit (05 §1), as an admission policy has it: the API server
# refuses a pod asking for more than it may use. Waited for as the key cap's policy is.
service_sized() { serving "{ resources: $1 }"; }
for _ in $(seq 30); do
    k apply --dry-run=server -f - <<<"$(service_sized '{ requests: { memory: 2Gi }, limits: { memory: 1Gi } }')" >/dev/null 2>&1 || break
    sleep 2
done
admitted "a service's requests at their limits" "$(service_sized '{ requests: { cpu: "2", memory: 1Gi }, limits: { cpu: 2000m, memory: 1024Mi } }')"
admitted "a service's request of one resource and limit of another" "$(service_sized '{ requests: { cpu: "64" }, limits: { memory: 1Gi } }')"
refused "a service's memory request above its limit" "above it: memory" "$(service_sized '{ requests: { cpu: "2", memory: 2Gi }, limits: { memory: 1Gi } }')"
refused "a service's CPU request above its limit, in bare integers" "above it: cpu" "$(service_sized '{ requests: { cpu: 3 }, limits: { cpu: 2 } }')"
# A service pod's resources are cpu, memory and ephemeral-storage alone, none negative, as
# a proxy's are (#860): by the CRD's own rules.
admitted "a service's resources of each it uses" "$(service_sized '{ requests: { cpu: "2", memory: 1Gi, ephemeral-storage: 1Gi }, limits: { memory: 1Gi } }')"
refused "a service's resource of another name" "must be cpu, memory or ephemeral-storage" "$(service_sized '{ requests: { example.com/gpu: 1 }, limits: { example.com/gpu: 1 } }')"
refused "a service's negative limit" "must not be negative" "$(service_sized '{ limits: { memory: -1Gi } }')"
refused "a service's negative request, in a bare integer" "must not be negative" "$(service_sized '{ requests: { cpu: -2 } }')"

# What the PlatformDefaults' rules admit and refuse.
platform_defaults() {
    printf 'apiVersion: gateway.edgerush.dev/v1alpha1\nkind: PlatformDefaults\nmetadata: { name: %s }\n%s\n' "$1" "${2:-}"
}
# One allowance for the ControlPlanes of namespace `edge`, of `$1`.
allowing() {
    platform_defaults default "spec:
  watchScopes:
    - controlPlanes: { namespaceSelector: { matchLabels: { kubernetes.io/metadata.name: edge } } }
      namespaces: $1"
}
admitted "PlatformDefaults of no allowance" "$(platform_defaults default)"
admitted "PlatformDefaults of an allowance of All and one of a selector" "$(platform_defaults default 'spec:
  watchScopes:
    - controlPlanes: { namespaceSelector: { matchLabels: { kubernetes.io/metadata.name: edge } } }
      namespaces: { from: All }
    - controlPlanes: { namespaceSelector: { matchExpressions: [{ key: tenant, operator: In, values: [payments] }] } }
      namespaces: { from: Selector, selector: { matchLabels: { team: payments } } }')"
refused "PlatformDefaults not named default" "named default" "$(platform_defaults other)"
refused "an allowance of a selector of no requirement" "at least one requirement" "$(allowing '{ from: Selector, selector: {} }')"
refused "an allowance for the ControlPlanes of every namespace" "at least one requirement" "$(platform_defaults default 'spec:
  watchScopes:
    - controlPlanes: { namespaceSelector: {} }
      namespaces: { from: All }')"
refused "an allowance selecting without a selector" "selector must be given" "$(allowing '{ from: Selector }')"
refused "an allowance of All with a selector" "selector must be given" "$(allowing '{ from: All, selector: { matchLabels: { a: b } } }')"
refused "an allowance of its own namespace alone" "spec.watchScopes[0].namespaces.from" "$(allowing '{ from: Same }')"
refused "an allowance of an operator Kubernetes does not have" "operator must be" "$(allowing '{ from: Selector, selector: { matchExpressions: [{ key: a, operator: Near }] } }')"
admitted "PlatformDefaults of a Gateway-first entry" "$(platform_defaults default 'spec:
  gatewayClasses:
    - name: payments
      dataPlane: { replicas: { min: 2, max: 10 }, service: { type: LoadBalancer } }')"
refused "a Gateway-first entry holding ingress" "unknown field" "$(platform_defaults default 'spec:
  gatewayClasses:
    - name: payments
      dataPlane: { ingress: { httpPort: 80, httpsPort: 443 } }')"
refused "two Gateway-first entries of one class" "Duplicate value" "$(platform_defaults default 'spec:
  gatewayClasses: [{ name: payments }, { name: payments }]')"
# `entries_sized <resources>`: PlatformDefaults of two Gateway-first entries, the second,
# of class payments, with those resources. An entry's requests are held to their limits as
# a DataPlane's are (05 §1), by an admission policy of its own, waited for as the others.
entries_sized() {
    platform_defaults default "spec:
  gatewayClasses:
    - name: web
      dataPlane: { resources: { requests: { cpu: 500m }, limits: { cpu: '1' } } }
    - name: payments
      dataPlane: { resources: $1 }"
}
for _ in $(seq 30); do
    k apply --dry-run=server -f - <<<"$(entries_sized '{ requests: { cpu: 3200m }, limits: { cpu: "3" } }')" >/dev/null 2>&1 || break
    sleep 2
done
admitted "Gateway-first entries' requests at or below their limits" "$(entries_sized '{ requests: { cpu: 3200m, memory: 1Gi }, limits: { cpu: 3500m, memory: 1Gi } }')"
admitted "a Gateway-first entry's request of one resource and limit of another" "$(entries_sized '{ requests: { cpu: "64" }, limits: { memory: 1Gi } }')"
refused "a Gateway-first entry's CPU request above its limit" "not so of: payments" "$(entries_sized '{ requests: { cpu: 3200m }, limits: { cpu: "3" } }')"
refused "a Gateway-first entry's memory request above its limit, in bytes" "not so of: payments" "$(entries_sized '{ requests: { memory: 1073741825 }, limits: { memory: 1Gi } }')"
# An entry's resources are cpu, memory and ephemeral-storage alone, none negative, as a
# DataPlane's are (#860): by the CRD's own rules.
admitted "a Gateway-first entry's resources of each a proxy uses" "$(entries_sized '{ requests: { cpu: "1", memory: 1Gi, ephemeral-storage: 1Gi } }')"
refused "a Gateway-first entry's huge pages" "must be cpu, memory or ephemeral-storage" "$(entries_sized '{ requests: { memory: 1Gi, hugepages-2Mi: 4Mi }, limits: { hugepages-2Mi: 4Mi } }')"
refused "a Gateway-first entry's negative request" "must not be negative" "$(entries_sized '{ requests: { cpu: "-1" } }')"
refused "a Gateway-first entry's negative limit, in a bare integer" "must not be negative" "$(entries_sized '{ limits: { memory: -1 } }')"
# `entries_capped <memory> <maxKeyBytes>`: PlatformDefaults of two Gateway-first entries,
# the second, of class payments, limiting locally within that cap, its pods' memory limit
# that. An entry's key cap is held to its memory limit as a DataPlane's is (05 §1), by an
# admission policy of its own, waited for as the others: 512 Mi holds 357,913,941 bytes
# with half as much again, and no more.
entries_capped() {
    platform_defaults default "spec:
  gatewayClasses:
    - name: web
      dataPlane: { resources: { limits: { memory: 1Gi } }, rateLimiting: { mode: Local, maxKeyBytes: 1048576 } }
    - name: payments
      dataPlane: { resources: { limits: { memory: $1 } }, rateLimiting: { mode: Local, maxKeyBytes: $2 } }"
}
for _ in $(seq 30); do
    k apply --dry-run=server -f - <<<"$(entries_capped 512Mi 357913942)" >/dev/null 2>&1 || break
    sleep 2
done
admitted "Gateway-first entries' bounds on keys their memory limits hold with half as much again" "$(entries_capped 512Mi 357913941)"
admitted "a Gateway-first entry's bound on keys its memory limit, in bytes, holds with half as much again" "$(entries_capped 536870912 357913941)"
admitted "a Gateway-first entry's bound on keys with no memory limit" "$(platform_defaults default 'spec:
  gatewayClasses:
    - name: payments
      dataPlane: { rateLimiting: { mode: Local, maxKeyBytes: 1099511627776 } }')"
refused "a Gateway-first entry's bound on keys its memory limit cannot hold with half as much again" "not so of: payments" "$(entries_capped 512Mi 357913942)"
refused "a Gateway-first entry's bound on keys its memory limit, in bytes, cannot hold with half as much again" "not so of: payments" "$(entries_capped 536870912 357913942)"
refused "a Gateway-first entry's bound on keys its memory limit, quoted bytes, cannot hold with half as much again" "not so of: payments" "$(entries_capped '"536870912"' 357913942)"
# `key_fetch <keyFetch>`: PlatformDefaults of that key fetch.
key_fetch() { platform_defaults default "spec: { keyFetch: $1 }"; }
admitted "PlatformDefaults of a key fetch's list and plain http" "$(key_fetch "{ hosts: [keycloak.auth.svc, '*.okta.com'], plainHttp: Allow }")"
admitted "PlatformDefaults of a key fetch of 64 hosts" "$(key_fetch "{ hosts: [$(seq -s, -f 'idp%g.example' 1 64)] }")"
refused "a key fetch's host in upper case" "spec.keyFetch.hosts[0]" "$(key_fetch '{ hosts: [Keycloak.auth.svc] }')"
refused "a key fetch's host of a port" "spec.keyFetch.hosts[0]" "$(key_fetch "{ hosts: ['idp.example:443'] }")"
refused "a key fetch's wildcard not leftmost" "spec.keyFetch.hosts[0]" "$(key_fetch "{ hosts: ['idp.*.example'] }")"
refused "a key fetch's wildcard alone" "spec.keyFetch.hosts[0]" "$(key_fetch "{ hosts: ['*'] }")"
refused "a key fetch's host twice" "Duplicate value" "$(key_fetch '{ hosts: [idp.example, idp.example] }')"
refused "a key fetch of more than 64 hosts" "spec.keyFetch.hosts" "$(key_fetch "{ hosts: [$(seq -s, -f 'idp%g.example' 1 65)] }")"
refused "a key fetch's plain http of another value" "spec.keyFetch.plainHttp" "$(key_fetch '{ plainHttp: Yes }')"

# What the DataPlane's rules refuse.
refused "a DataPlane whose name is no DNS label" "must be a DNS label" "$(data_plane pub.lic '  ingress: { httpPort: 80, httpsPort: 443 }')"
refused "a DataPlane of a name too long for its Service's" "at most 48" "$(data_plane "$(name 49)" '  ingress: { httpPort: 80, httpsPort: 443 }')"
refused "a DataPlane of neither API" "serves ingress, gateway or both" "$(data_plane public '  replicas: { min: 1 }')"
refused "a DataPlane naming a Gateway beside a gateway of its own" "serves that Gateway alone" "$(data_plane api '  gatewayRef: { name: web }
  gateway: { listeners: [{ name: http, port: 80, protocol: HTTP }] }')"
refused "a DataPlane naming a Gateway beside ingress" "serves that Gateway alone" "$(data_plane api '  gatewayRef: { name: web }
  ingress: { httpPort: 80, httpsPort: 443 }')"
refused "a DataPlane naming no ControlPlane" "spec.controlPlaneRef" "apiVersion: gateway.edgerush.dev/v1alpha1
kind: DataPlane
metadata: { name: public, namespace: edge }
spec: { ingress: { httpPort: 80, httpsPort: 443 } }"
refused "a gateway of no listener" "spec.gateway.listeners" "$(data_plane api '  gateway: { listeners: [] }')"
refused "a gateway's HTTP listener with TLS" "tls must not be specified" "$(data_plane api '  gateway: { listeners: [{ name: http, port: 80, protocol: HTTP, tls: { certificateRefs: [{ name: c }] } }] }')"
refused "a gateway's two listeners of one name" "Duplicate value" "$(data_plane api '  gateway: { listeners: [{ name: http, port: 80, protocol: HTTP }, { name: http, port: 81, protocol: HTTP }] }')"
refused "Ingress without its HTTPS port" "spec.ingress.httpsPort" "$(data_plane public '  ingress: { httpPort: 80 }')"
refused "Ingress of one port twice" "httpPort and httpsPort must differ" "$(data_plane public '  ingress: { httpPort: 80, httpsPort: 80 }')"
refused "Ingress over HTTP on the health port" "may be 19081" "$(data_plane public '  ingress: { httpPort: 19081, httpsPort: 443 }')"
refused "Ingress over HTTPS on the health port" "may be 19081" "$(data_plane public '  ingress: { httpPort: 80, httpsPort: 19081 }')"
refused "a drain delay below 0" "spec.drainDelaySeconds" "$(data_plane public '  ingress: { httpPort: 80, httpsPort: 443 }
  drainDelaySeconds: -1')"
refused "a drain delay past 300 seconds" "spec.drainDelaySeconds" "$(data_plane public '  ingress: { httpPort: 80, httpsPort: 443 }
  drainDelaySeconds: 301')"
refused "replicas of max below min" "max must not be below min" "$(data_plane public '  ingress: { httpPort: 80, httpsPort: 443 }
  replicas: { min: 3, max: 2 }')"
refused "one port's settings given twice" "Duplicate value" "$(data_plane public '  ingress: { httpPort: 80, httpsPort: 443 }
  ports: [{ port: 443, requestId: Pass }, { port: 443, requestId: Generate }]')"
refused "an IP family in lower case" "spec.ipFamily" "$(data_plane public '  ingress: { httpPort: 80, httpsPort: 443 }
  ipFamily: ipv4')"
refused "a file access log of no path" "path must be given" "$(data_plane public '  ingress: { httpPort: 80, httpsPort: 443 }
  ports: [{ port: 80, accessLog: { type: File } }]')"
refused "a ClusterIP Service with a load balancer class" "a LoadBalancer's alone" "$(data_plane public '  ingress: { httpPort: 80, httpsPort: 443 }
  service: { type: ClusterIP, loadBalancerClass: example.com/lb }')"
# A DataPlane's rate limiting: `limiting <rateLimiting>`, a DataPlane of Ingress with it.
limiting() {
    data_plane public "  ingress: { httpPort: 80, httpsPort: 443 }
  rateLimiting: $1"
}
# `limit <fields>`: one limit, of name per-client, with `fields`, limited locally.
limit() {
    limiting "{ mode: Local, global: [{ name: per-client, $1 }] }"
}
admitted "a DataPlane limiting locally under a limit of each model" "$(limiting '
    mode: Local
    maxKeyBytes: 1048576
    global:
      - { name: per-client, key: Client, model: { bucket: { rate: 100/s, burst: 200 } } }
      - { name: writes, match: { methods: [POST], pathPrefix: /v1/ }, key: Client, model: { fixedWindow: { limit: 10, window: 1m } }, dryRun: true }
      - { name: hourly, key: Client, model: { rollingWindow: { limit: 100, window: 1h, slots: 60 } } }
      - { name: ceiling, key: None, status: 503, model: { bucket: { rate: 1000/s, burst: 1000 } } }
      - { name: provider, key: None, model: { bucket: { rate: 50/s, burst: 50 } } }')"
admitted "a DataPlane limiting under limits keyed by what an AuthPolicy establishes" "$(limiting '
    mode: Local
    global:
      - { name: per-key, key: APIKey, model: { bucket: { rate: 100/s, burst: 100 } } }
      - { name: per-user, key: User, model: { bucket: { rate: 100/s, burst: 100 } } }
      - { name: per-caller, key: Principal, model: { bucket: { rate: 100/s, burst: 100 } } }')"
admitted "a DataPlane whose rate limiting is disabled" "$(limiting '{ mode: Disabled }')"
waits='{ timeoutMs: 20, whenUnreachable: Local, healthCheck: { intervalMs: 100, timeoutMs: 1000, misses: 3 } }'
admitted "a DataPlane limiting synchronously" "$(limiting "
    mode: Synchronous
    maxKeyBytes: 1048576
    synchronous: $waits
    global: [{ name: per-client, key: Client, model: { bucket: { rate: 100/s, burst: 200 } } }]")"
reconnect=$(k apply --dry-run=server -o jsonpath='{.spec.rateLimiting.synchronous.timeoutsBeforeReconnect}' -f - <<<"$(limiting "{ mode: Synchronous, synchronous: $waits }")")
[ "$reconnect" = 2 ] || fail "a synchronous wait left to its default reconnects after $reconnect"
pass "a synchronous wait left to its default reconnects after two timeouts in a row"
admitted "a synchronous wait reconnecting after one timeout" "$(limiting '{ mode: Synchronous, synchronous: { timeoutMs: 20, whenUnreachable: Allow, timeoutsBeforeReconnect: 1, healthCheck: { intervalMs: 100, timeoutMs: 1000, misses: 3 } } }')"
admitted "a DataPlane limiting asynchronously, of every default" "$(limiting '{ mode: Asynchronous }')"
admitted "a DataPlane limiting asynchronously, of each setting" "$(limiting '{ mode: Asynchronous, asynchronous: { cycleMs: 20, scheduleKeys: false } }')"
refused "a rate-limiting mode the DataPlane does not take" "spec.rateLimiting.mode" "$(limiting '{ mode: Off }')"
refused "rate limiting of no mode" "spec.rateLimiting.mode" "$(limiting '{ global: [] }')"
refused "a bound on keys with rate limiting disabled" "not Disabled" "$(limiting '{ mode: Disabled, maxKeyBytes: 1048576 }')"
# `capped <memory> <maxKeyBytes>`: a DataPlane limiting locally within that cap, its pods'
# memory limit that. A cap and half as much again must be below the limit (06 §8), as an
# admission policy has it: 512 Mi holds 357,913,941 bytes so, and no more.
capped() {
    data_plane public "  ingress: { httpPort: 80, httpsPort: 443 }
  resources: { limits: { memory: $1 } }
  rateLimiting: { mode: Local, maxKeyBytes: $2 }"
}
# A policy is enforced some seconds after it is made: until then, the cap it refuses is let
# through. Waited for here, at most a minute, so that what follows judges the policy itself.
for _ in $(seq 30); do
    k apply --dry-run=server -f - <<<"$(capped 512Mi 357913942)" >/dev/null 2>&1 || break
    sleep 2
done
admitted "a bound on keys its memory limit holds with half as much again" "$(capped 512Mi 357913941)"
admitted "a bound on keys with no memory limit" "$(limiting '{ mode: Local, maxKeyBytes: 1099511627776 }')"
admitted "a bound on keys its memory limit, in bytes, holds with half as much again" "$(capped 536870912 357913941)"
refused "a bound on keys its memory limit cannot hold with half as much again" "half as much again" "$(capped 512Mi 357913942)"
refused "a bound on keys its memory limit, in bytes, cannot hold with half as much again" "half as much again" "$(capped 536870912 357913942)"
refused "a bound on keys its memory limit, quoted bytes, cannot hold with half as much again" "half as much again" "$(capped '"536870912"' 357913942)"
# `sized <resources>`: a DataPlane of Ingress whose pods have those resources. A request is
# at most its limit (05 §1), as an admission policy has it: the API server refuses a pod
# asking for more than it may use, and with it the Deployment the operator writes. Waited
# for as the key cap's policy is.
sized() {
    data_plane public "  ingress: { httpPort: 80, httpsPort: 443 }
  resources: $1"
}
for _ in $(seq 30); do
    k apply --dry-run=server -f - <<<"$(sized '{ requests: { cpu: 3200m }, limits: { cpu: "3" } }')" >/dev/null 2>&1 || break
    sleep 2
done
admitted "requests at their limits, however each is written" "$(sized '{ requests: { cpu: 3, memory: 1Gi, ephemeral-storage: "1073741824" }, limits: { cpu: 3000m, memory: 1024Mi, ephemeral-storage: 1Gi } }')"
admitted "a CPU request below its limit and above it rounded down" "$(sized '{ requests: { cpu: 3200m }, limits: { cpu: 3500m } }')"
admitted "a request of one resource and a limit of another" "$(sized '{ requests: { cpu: "64" }, limits: { memory: 1Gi } }')"
admitted "requests of no limit" "$(sized '{ requests: { cpu: "64", memory: 64Gi } }')"
admitted "limits of no request" "$(sized '{ limits: { cpu: "2", memory: 1Gi } }')"
refused "a CPU request above its limit" "above it: cpu" "$(sized '{ requests: { cpu: 3200m }, limits: { cpu: "3" } }')"
refused "a memory request above its limit" "above it: memory" "$(sized '{ requests: { cpu: "1", memory: 2Gi }, limits: { cpu: "2", memory: 1Gi } }')"
refused "a request above its limit, in bare integers" "above it: memory" "$(sized '{ requests: { memory: 1073741825 }, limits: { memory: 1073741824 } }')"
refused "a request in bytes above its limit as a quantity" "above it: memory" "$(sized '{ requests: { memory: 1073741825 }, limits: { memory: 1Gi } }')"
refused "a request of another resource above its limit" "above it: ephemeral-storage" "$(sized '{ requests: { ephemeral-storage: 2Gi }, limits: { ephemeral-storage: 1Gi } }')"
# A proxy's resources are cpu, memory and ephemeral-storage alone, none negative (05 §1,
# #860): it uses no other, and for those the API server refuses nothing else of a pod but
# a request above its limit, judged above. By the CRD's own rules, each map's.
admitted "quantities of none, however each is written" "$(sized '{ requests: { cpu: 0, memory: "0" }, limits: { ephemeral-storage: 0Gi } }')"
refused "a resource's name misspelt" "must be cpu, memory or ephemeral-storage" "$(sized '{ requests: { cpus: "1" } }')"
refused "huge pages" "must be cpu, memory or ephemeral-storage" "$(sized '{ requests: { memory: 1Gi, hugepages-2Mi: 4Mi }, limits: { memory: 1Gi, hugepages-2Mi: 4Mi } }')"
refused "a device" "must be cpu, memory or ephemeral-storage" "$(sized '{ requests: { example.com/gpu: 1 }, limits: { example.com/gpu: 1 } }')"
refused "a device in limits alone" "must be cpu, memory or ephemeral-storage" "$(sized '{ limits: { cpu: "2", example.com/gpu: 1 } }')"
refused "a negative request" "must not be negative" "$(sized '{ requests: { memory: -1Gi } }')"
refused "a negative request, in a bare integer" "must not be negative" "$(sized '{ requests: { cpu: -1 } }')"
refused "a negative limit" "must not be negative" "$(sized '{ limits: { cpu: "-500m" } }')"
refused "the synchronous mode without how a request waits" "synchronous must be given" "$(limiting '{ mode: Synchronous }')"
refused "how a request waits for its owner, in another mode" "synchronous must be given" "$(limiting "{ mode: Asynchronous, synchronous: $waits }")"
refused "a synchronous wait without what decides an owner unheard" "spec.rateLimiting.synchronous.whenUnreachable" "$(limiting '{ mode: Synchronous, synchronous: { timeoutMs: 20, healthCheck: { intervalMs: 100, timeoutMs: 1000, misses: 3 } } }')"
refused "what decides an owner unheard, in lower case" "spec.rateLimiting.synchronous.whenUnreachable" "$(limiting '{ mode: Synchronous, synchronous: { timeoutMs: 20, whenUnreachable: allow, healthCheck: { intervalMs: 100, timeoutMs: 1000, misses: 3 } } }')"
refused "a wait for the owner of no time" "spec.rateLimiting.synchronous.timeoutMs" "$(limiting '{ mode: Synchronous, synchronous: { timeoutMs: 0, whenUnreachable: Allow, healthCheck: { intervalMs: 100, timeoutMs: 1000, misses: 3 } } }')"
refused "a reconnect after no timeout" "spec.rateLimiting.synchronous.timeoutsBeforeReconnect" "$(limiting '{ mode: Synchronous, synchronous: { timeoutMs: 20, whenUnreachable: Allow, timeoutsBeforeReconnect: 0, healthCheck: { intervalMs: 100, timeoutMs: 1000, misses: 3 } } }')"
refused "a synchronous wait without how pods are checked" "spec.rateLimiting.synchronous.healthCheck" "$(limiting '{ mode: Synchronous, synchronous: { timeoutMs: 20, whenUnreachable: Allow } }')"
refused "checks of no interval" "spec.rateLimiting.synchronous.healthCheck.intervalMs" "$(limiting '{ mode: Synchronous, synchronous: { timeoutMs: 20, whenUnreachable: Allow, healthCheck: { intervalMs: 0, timeoutMs: 1000, misses: 3 } } }')"
refused "a check of no time" "spec.rateLimiting.synchronous.healthCheck.timeoutMs" "$(limiting '{ mode: Synchronous, synchronous: { timeoutMs: 20, whenUnreachable: Allow, healthCheck: { intervalMs: 100, timeoutMs: 0, misses: 3 } } }')"
refused "a pod marked down by no miss" "spec.rateLimiting.synchronous.healthCheck.misses" "$(limiting '{ mode: Synchronous, synchronous: { timeoutMs: 20, whenUnreachable: Allow, healthCheck: { intervalMs: 100, timeoutMs: 1000, misses: 0 } } }')"
refused "checks without how many misses" "spec.rateLimiting.synchronous.healthCheck.misses" "$(limiting '{ mode: Synchronous, synchronous: { timeoutMs: 20, whenUnreachable: Allow, healthCheck: { intervalMs: 100, timeoutMs: 1000 } } }')"
refused "the asynchronous mode's settings in another" "asynchronous is for the Asynchronous mode alone" "$(limiting "{ mode: Synchronous, synchronous: $waits, asynchronous: { cycleMs: 20 } }")"
refused "a cycle of no time" "spec.rateLimiting.asynchronous.cycleMs" "$(limiting '{ mode: Asynchronous, asynchronous: { cycleMs: 0 } }')"
refused "a limit of no model" "one of bucket, fixedWindow and rollingWindow" "$(limit 'key: Client, model: {}')"
refused "a limit of two models" "one of bucket, fixedWindow and rollingWindow" "$(limit 'key: Client, model: { bucket: { rate: 1/s, burst: 1 }, fixedWindow: { limit: 1, window: 1s } }')"
refused "a limit keyed by what it does not know" "spec.rateLimiting.global[0].key" "$(limit 'key: Header, model: { bucket: { rate: 1/s, burst: 1 } }')"
refused "a limit's status beside a key" "status is said only beside key None" "$(limit 'key: Client, status: 503, model: { bucket: { rate: 1/s, burst: 1 } }')"
refused "a limit's status beside a caller's key" "status is said only beside key None" "$(limit 'key: Principal, status: 503, model: { bucket: { rate: 1/s, burst: 1 } }')"
refused "a limit's status of neither 429 nor 503" "spec.rateLimiting.global[0].status" "$(limit 'key: None, status: 404, model: { bucket: { rate: 1/s, burst: 1 } }')"
refused "a rate of no unit" "spec.rateLimiting.global[0].model.bucket.rate" "$(limit 'key: Client, model: { bucket: { rate: "100", burst: 1 } }')"
refused "a window of no unit" "spec.rateLimiting.global[0].model.fixedWindow.window" "$(limit 'key: Client, model: { fixedWindow: { limit: 1, window: "60" } }')"
refused "a rolling window of one slot" "spec.rateLimiting.global[0].model.rollingWindow.slots" "$(limit 'key: Client, model: { rollingWindow: { limit: 1, window: 1s, slots: 1 } }')"
refused "a method in lower case" "spec.rateLimiting.global[0].match.methods[0]" "$(limit 'match: { methods: [post] }, key: Client, model: { bucket: { rate: 1/s, burst: 1 } }')"
refused "a path prefix that is no path" "spec.rateLimiting.global[0].match.pathPrefix" "$(limit 'match: { pathPrefix: v1 }, key: Client, model: { bucket: { rate: 1/s, burst: 1 } }')"
refused "two limits of one name" "Duplicate value" "$(limiting '{ mode: Local, global: [{ name: a, key: Client, model: { bucket: { rate: 1/s, burst: 1 } } }, { name: a, key: Client, model: { bucket: { rate: 2/s, burst: 1 } } }] }')"

# What a RateLimitPolicy's rules admit and refuse: `policy <spec>`, a policy of `spec`'s
# fields, each line indented as spec's.
policy() {
    printf 'apiVersion: gateway.edgerush.dev/v1alpha1\nkind: RateLimitPolicy\nmetadata: { name: checkout, namespace: edge }\nspec:\n%s\n' "$1"
}
# `target <kind> <name> [section]`: a target of Gateway API's, or Ingress's.
target() {
    local group=gateway.networking.k8s.io
    if [ "$1" = Ingress ]; then group=networking.k8s.io; fi
    printf '{ group: %s, kind: %s, name: %s%s }' "$group" "$1" "$2" "${3:+, sectionName: $3}"
}
per_client='  limits: [{ name: per-client, key: Client, model: { bucket: { rate: 10/s, burst: 10 } } }]'
admitted "a RateLimitPolicy on a Gateway" "$(policy "  targetRefs: [$(target Gateway web)]
$per_client")"
admitted "a RateLimitPolicy on two listeners" "$(policy "  targetRefs: [$(target Gateway web http), $(target Gateway web https)]
$per_client")"
admitted "a RateLimitPolicy on a ListenerSet" "$(policy "  targetRefs: [$(target ListenerSet team)]
$per_client")"
admitted "a RateLimitPolicy on a ListenerSet's listener" "$(policy "  targetRefs: [$(target ListenerSet team http)]
$per_client")"
admitted "a RateLimitPolicy on an HTTPRoute and a GRPCRoute" "$(policy "  targetRefs: [$(target HTTPRoute shop), $(target GRPCRoute orders)]
$per_client")"
admitted "a RateLimitPolicy on rules of an HTTPRoute and a GRPCRoute" "$(policy "  targetRefs: [$(target HTTPRoute shop checkout), $(target GRPCRoute orders place)]
$per_client")"
admitted "a RateLimitPolicy on an Ingress, of ignore alone" "$(policy "  targetRefs: [$(target Ingress shop)]
  ignore: [platform-per-ip]")"
admitted "a RateLimitPolicy of limits and ignore" "$(policy "  targetRefs: [$(target HTTPRoute shop checkout)]
  limits:
    - { name: writes, match: { methods: [POST], pathPrefix: /cart/ }, key: Client, model: { fixedWindow: { limit: 10, window: 1m } }, dryRun: true }
    - { name: hourly, key: Client, model: { rollingWindow: { limit: 100, window: 1h, slots: 60 } } }
  ignore: [platform-per-ip, platform-writes]")"
admitted "a RateLimitPolicy of limits, ignoring nothing" "$(policy "  targetRefs: [$(target Gateway web)]
$per_client
  ignore: []")"
admitted "a RateLimitPolicy of no limit, of ignore" "$(policy "  targetRefs: [$(target Gateway web)]
  limits: []
  ignore: [platform-per-ip]")"
admitted "a RateLimitPolicy ignoring every less specific limit" "$(policy "  targetRefs: [$(target HTTPRoute health)]
  ignore: [\"*\"]")"
admitted "a RateLimitPolicy keyed by what an AuthPolicy establishes" "$(policy "  targetRefs: [$(target Gateway web)]
  limits:
    - { name: per-key, key: APIKey, model: { bucket: { rate: 10/s, burst: 10 } } }
    - { name: per-user, key: User, model: { bucket: { rate: 10/s, burst: 10 } } }
    - { name: per-caller, key: Principal, model: { bucket: { rate: 10/s, burst: 10 } } }")"
# `routes <n>`: targets of `n` HTTPRoutes, each its own.
routes() {
    local i targets
    targets=$(target HTTPRoute r1)
    for i in $(seq 2 "$1"); do targets="$targets, $(target HTTPRoute "r$i")"; done
    printf '%s' "$targets"
}
admitted "a RateLimitPolicy of 16 targets" "$(policy "  targetRefs: [$(routes 16)]
$per_client")"
refused "a RateLimitPolicy of no target" "spec.targetRefs" "$(policy "  targetRefs: []
$per_client")"
refused "a RateLimitPolicy naming no targets" "spec.targetRefs" "$(policy "$per_client")"
refused "a RateLimitPolicy of 17 targets" "spec.targetRefs" "$(policy "  targetRefs: [$(routes 17)]
$per_client")"
refused "a RateLimitPolicy on a Service" "a target is a Gateway, ListenerSet, HTTPRoute or GRPCRoute" "$(policy "  targetRefs: [{ group: '', kind: Service, name: shop }]
$per_client")"
refused "a RateLimitPolicy on a TLSRoute" "a target is a Gateway, ListenerSet, HTTPRoute or GRPCRoute" "$(policy "  targetRefs: [$(target TLSRoute shop)]
$per_client")"
refused "a RateLimitPolicy on an Ingress of Gateway API's group" "a target is a Gateway, ListenerSet, HTTPRoute or GRPCRoute" "$(policy "  targetRefs: [{ group: gateway.networking.k8s.io, kind: Ingress, name: shop }]
$per_client")"
refused "a RateLimitPolicy on a Gateway of Ingress's group" "a target is a Gateway, ListenerSet, HTTPRoute or GRPCRoute" "$(policy "  targetRefs: [{ group: networking.k8s.io, kind: Gateway, name: web }]
$per_client")"
refused "a RateLimitPolicy on a Gateway and a route" "of one level" "$(policy "  targetRefs: [$(target Gateway web), $(target HTTPRoute shop)]
$per_client")"
refused "a RateLimitPolicy on a Gateway and a ListenerSet" "of one level" "$(policy "  targetRefs: [$(target Gateway web), $(target ListenerSet team)]
$per_client")"
refused "a RateLimitPolicy on a route and an Ingress" "of one level" "$(policy "  targetRefs: [$(target HTTPRoute shop), $(target Ingress shop)]
$per_client")"
refused "a RateLimitPolicy on a listener and a Gateway" "name a section, or none" "$(policy "  targetRefs: [$(target Gateway web http), $(target Gateway api)]
$per_client")"
refused "a RateLimitPolicy on a rule and a route" "name a section, or none" "$(policy "  targetRefs: [$(target HTTPRoute shop checkout), $(target GRPCRoute orders)]
$per_client")"
refused "a RateLimitPolicy naming a target twice" "named once" "$(policy "  targetRefs: [$(target HTTPRoute shop), $(target HTTPRoute shop)]
$per_client")"
refused "a RateLimitPolicy naming a rule twice" "named once" "$(policy "  targetRefs: [$(target HTTPRoute shop checkout), $(target HTTPRoute shop checkout)]
$per_client")"
refused "a RateLimitPolicy naming an Ingress's section" "an Ingress has no sections" "$(policy "  targetRefs: [$(target Ingress shop rule)]
$per_client")"
refused "a RateLimitPolicy of neither limits nor ignore" "a limit, a name to ignore, or both" "$(policy "  targetRefs: [$(target Gateway web)]")"
refused "a RateLimitPolicy of no limit" "a limit, a name to ignore, or both" "$(policy "  targetRefs: [$(target Gateway web)]
  limits: []")"
refused "a RateLimitPolicy ignoring nothing" "a limit, a name to ignore, or both" "$(policy "  targetRefs: [$(target Gateway web)]
  ignore: []")"
refused "a RateLimitPolicy of no limit, ignoring nothing" "a limit, a name to ignore, or both" "$(policy "  targetRefs: [$(target Gateway web)]
  limits: []
  ignore: []")"
refused "a RateLimitPolicy ignoring \"*\" and a name" "stands alone" "$(policy "  targetRefs: [$(target Gateway web)]
  ignore: [\"*\", platform-per-ip]")"
refused "a RateLimitPolicy ignoring a name twice" "Duplicate value" "$(policy "  targetRefs: [$(target Gateway web)]
  ignore: [platform-per-ip, platform-per-ip]")"
refused "a RateLimitPolicy's limit of no model" "one of bucket, fixedWindow and rollingWindow" "$(policy "  targetRefs: [$(target Gateway web)]
  limits: [{ name: per-client, key: Client, model: {} }]")"
refused "a RateLimitPolicy's limit keyed by what it does not know" "spec.limits[0].key" "$(policy "  targetRefs: [$(target Gateway web)]
  limits: [{ name: per-client, key: Header, model: { bucket: { rate: 1/s, burst: 1 } } }]")"
refused "a RateLimitPolicy's limit's status beside a key" "status is said only beside key None" "$(policy "  targetRefs: [$(target Gateway web)]
  limits: [{ name: per-client, key: Client, status: 503, model: { bucket: { rate: 1/s, burst: 1 } } }]")"
refused "a RateLimitPolicy's two limits of one name" "Duplicate value" "$(policy "  targetRefs: [$(target Gateway web)]
  limits: [{ name: a, key: Client, model: { bucket: { rate: 1/s, burst: 1 } } }, { name: a, key: Client, model: { bucket: { rate: 2/s, burst: 1 } } }]")"

# What an AuthPolicy's rules admit and refuse: `auth <spec>`, a policy of `spec`'s fields,
# each line indented as spec's.
auth() {
    printf 'apiVersion: gateway.edgerush.dev/v1alpha1\nkind: AuthPolicy\nmetadata: { name: shop, namespace: edge }\nspec:\n%s\n' "$1"
}
# `issuers <n>`: `n` issuers, each its own, each of the key set `{}`, which the CRD takes:
# what a key set holds is the webhook's to judge.
issuers() {
    local i list
    list="{ issuer: 'https://idp1.example/', jwks: { inline: '{}' } }"
    for i in $(seq 2 "$1"); do list="$list, { issuer: 'https://idp$i.example/', jwks: { inline: '{}' } }"; done
    printf '%s' "$list"
}
jwt="  jwt: { issuers: [$(issuers 1)] }"
admitted "an AuthPolicy on a Gateway" "$(auth "  targetRefs: [$(target Gateway web)]
$jwt")"
admitted "an AuthPolicy on an HTTPRoute and a GRPCRoute, keeping the token" "$(auth "  targetRefs: [$(target HTTPRoute shop), $(target GRPCRoute orders)]
  jwt: { forwardToken: true, issuers: [{ issuer: 'https://idp.example/', audiences: [shop, orders], jwks: { inline: '{}' } }] }")"
admitted "an AuthPolicy on rules of an HTTPRoute and a GRPCRoute" "$(auth "  targetRefs: [$(target HTTPRoute shop checkout), $(target GRPCRoute orders place)]
$jwt")"
admitted "an AuthPolicy on an Ingress" "$(auth "  targetRefs: [$(target Ingress shop)]
$jwt")"
admitted "an AuthPolicy asking nothing of a rule" "$(auth "  targetRefs: [$(target HTTPRoute shop health)]
  anonymous: {}")"
admitted "an AuthPolicy of 16 targets" "$(auth "  targetRefs: [$(routes 16)]
$jwt")"
admitted "an AuthPolicy of 16 issuers" "$(auth "  targetRefs: [$(target Gateway web)]
  jwt: { issuers: [$(issuers 16)] }")"
refused "an AuthPolicy of no target" "spec.targetRefs" "$(auth "  targetRefs: []
$jwt")"
refused "an AuthPolicy naming no targets" "spec.targetRefs" "$(auth "$jwt")"
refused "an AuthPolicy of 17 targets" "spec.targetRefs" "$(auth "  targetRefs: [$(routes 17)]
$jwt")"
refused "an AuthPolicy on a ListenerSet" "a target is a Gateway, HTTPRoute or GRPCRoute" "$(auth "  targetRefs: [$(target ListenerSet team)]
$jwt")"
refused "an AuthPolicy on a Service" "a target is a Gateway, HTTPRoute or GRPCRoute" "$(auth "  targetRefs: [{ group: '', kind: Service, name: shop }]
$jwt")"
refused "an AuthPolicy on an Ingress of Gateway API's group" "a target is a Gateway, HTTPRoute or GRPCRoute" "$(auth "  targetRefs: [{ group: gateway.networking.k8s.io, kind: Ingress, name: shop }]
$jwt")"
refused "an AuthPolicy on a Gateway and a route" "of one level" "$(auth "  targetRefs: [$(target Gateway web), $(target HTTPRoute shop)]
$jwt")"
refused "an AuthPolicy on a route and an Ingress" "of one level" "$(auth "  targetRefs: [$(target HTTPRoute shop), $(target Ingress shop)]
$jwt")"
refused "an AuthPolicy on a rule and a route" "name a section, or none" "$(auth "  targetRefs: [$(target HTTPRoute shop checkout), $(target GRPCRoute orders)]
$jwt")"
refused "an AuthPolicy naming a target twice" "named once" "$(auth "  targetRefs: [$(target HTTPRoute shop), $(target HTTPRoute shop)]
$jwt")"
refused "an AuthPolicy on a Gateway's listener" "only a route's rule is a section to name" "$(auth "  targetRefs: [$(target Gateway web http)]
$jwt")"
refused "an AuthPolicy naming an Ingress's section" "only a route's rule is a section to name" "$(auth "  targetRefs: [$(target Ingress shop rule)]
$jwt")"
refused "an AuthPolicy of none of jwt, apiKey, basic, clientCertificate and anonymous" "says \`anonymous\` alone" "$(auth "  targetRefs: [$(target Gateway web)]")"
refused "an AuthPolicy of jwt and anonymous" "says \`anonymous\` alone" "$(auth "  targetRefs: [$(target HTTPRoute shop)]
$jwt
  anonymous: {}")"
# A client certificate, alone or beside one method (#742): `names <list>` asks one of the
# names `list`.
names() {
    printf '  clientCertificate: { subjectAltNames: [%s] }' "$1"
}
admitted "an AuthPolicy asking a client certificate of each kind of name" "$(auth "  targetRefs: [$(target HTTPRoute shop)]
$(names "{ type: URI, uri: 'spiffe://partners.example/acme/billing' }, { type: Hostname, hostname: '*.acme.example' }, { type: URIPrefix, uri: 'spiffe://partners.example/beta/' }")")"
admitted "an AuthPolicy asking any client certificate beside a token" "$(auth "  targetRefs: [$(target HTTPRoute shop)]
  clientCertificate: {}
$jwt")"
refused "an AuthPolicy asking a client certificate beside anonymous" "says \`anonymous\` alone" "$(auth "  targetRefs: [$(target HTTPRoute shop)]
  clientCertificate: {}
  anonymous: {}")"
refused "an AuthPolicy asking a client certificate beside two methods" "says \`anonymous\` alone" "$(auth "  targetRefs: [$(target HTTPRoute shop)]
  clientCertificate: {}
$jwt
  basic: { realm: shop, secretRef: { name: users } }")"
refused "an AuthPolicy listing no name" "spec.clientCertificate.subjectAltNames" "$(auth "  targetRefs: [$(target HTTPRoute shop)]
$(names "")")"
refused "a Hostname saying a uri" "a Hostname says hostname" "$(auth "  targetRefs: [$(target HTTPRoute shop)]
$(names "{ type: Hostname, uri: 'spiffe://a/b' }")")"
refused "a URI saying a hostname" "a Hostname says hostname" "$(auth "  targetRefs: [$(target HTTPRoute shop)]
$(names "{ type: URI, hostname: a.example }")")"
refused "a hostname in capitals" "spec.clientCertificate.subjectAltNames[0].hostname" "$(auth "  targetRefs: [$(target HTTPRoute shop)]
$(names "{ type: Hostname, hostname: A.example }")")"
refused "a hostname that is an address" "no IP address" "$(auth "  targetRefs: [$(target HTTPRoute shop)]
$(names "{ type: Hostname, hostname: 10.0.0.1 }")")"
refused "a URI of no authority" "a scheme and an authority" "$(auth "  targetRefs: [$(target HTTPRoute shop)]
$(names "{ type: URI, uri: 'urn:acme:billing' }")")"
refused "a URI holding a space" "a scheme and an authority" "$(auth "  targetRefs: [$(target HTTPRoute shop)]
$(names "{ type: URI, uri: 'spiffe://a/b c' }")")"
refused "a URIPrefix not ending in /" "a URIPrefix ends in" "$(auth "  targetRefs: [$(target HTTPRoute shop)]
$(names "{ type: URIPrefix, uri: 'spiffe://a/b' }")")"
refused "a URIPrefix of a .. segment" "a URIPrefix ends in" "$(auth "  targetRefs: [$(target HTTPRoute shop)]
$(names "{ type: URIPrefix, uri: 'spiffe://a/b/../' }")")"
refused "a URIPrefix of an empty segment" "a URIPrefix ends in" "$(auth "  targetRefs: [$(target HTTPRoute shop)]
$(names "{ type: URIPrefix, uri: 'spiffe://a//' }")")"
refused "a URIPrefix holding %" "a URIPrefix ends in" "$(auth "  targetRefs: [$(target HTTPRoute shop)]
$(names "{ type: URIPrefix, uri: 'spiffe://a/%2e/' }")")"
refused "an AuthPolicy's anonymous holding a field" "unknown field" "$(auth "  targetRefs: [$(target HTTPRoute shop)]
  anonymous: { issuers: [] }")"
# `key <fields>`: an AuthPolicy on a Gateway asking an API key of `fields`; `user <fields>`,
# a user by basic authentication.
key() {
    auth "  targetRefs: [$(target Gateway web)]
  apiKey: { $1 }"
}
user() {
    auth "  targetRefs: [$(target Gateway web)]
  basic: { $1 }"
}
admitted "an AuthPolicy asking an API key" "$(key "header: X-Api-Key, secretRef: { name: shop-keys }")"
admitted "an AuthPolicy asking an API key, keeping it" "$(key "header: x-api-key, secretRef: { name: shop.keys }, forwardKey: true")"
admitted "an AuthPolicy asking a user" "$(user "realm: shop admin, secretRef: { name: shop-users }")"
admitted "an AuthPolicy asking a user, keeping the credentials, of a realm of 128 characters" "$(user "realm: '$(printf 'r%.0s' $(seq 127))!', secretRef: { name: shop-users }, forwardCredentials: true")"
refused "an AuthPolicy of an API key and a user" "says \`anonymous\` alone" "$(auth "  targetRefs: [$(target Gateway web)]
  apiKey: { header: x-api-key, secretRef: { name: shop-keys } }
  basic: { realm: shop, secretRef: { name: shop-users } }")"
refused "an AuthPolicy of jwt and an API key" "says \`anonymous\` alone" "$(auth "  targetRefs: [$(target Gateway web)]
$jwt
  apiKey: { header: x-api-key, secretRef: { name: shop-keys } }")"
refused "an AuthPolicy's API key of no header" "spec.apiKey.header" "$(key "secretRef: { name: shop-keys }")"
for header in Authorization authorization AUTHORIZATION; do
    refused "an AuthPolicy's API key from $header" "a key's header is never Authorization" "$(key "header: $header, secretRef: { name: shop-keys }")"
done
refused "an AuthPolicy's API key from a header that is no field name" "spec.apiKey.header" "$(key "header: 'x api key', secretRef: { name: shop-keys }")"
refused "an AuthPolicy's API key of no Secret" "spec.apiKey.secretRef" "$(key "header: x-api-key")"
refused "an AuthPolicy's API key of a Secret whose name is none" "spec.apiKey.secretRef.name" "$(key "header: x-api-key, secretRef: { name: Shop_Keys }")"
refused "an AuthPolicy's API key holding a field it does not know" "unknown field" "$(key "header: x-api-key, secretRef: { name: shop-keys }, query: key")"
refused "an AuthPolicy's user of no realm" "spec.basic.realm" "$(user "secretRef: { name: shop-users }")"
refused "an AuthPolicy's user of an empty realm" "spec.basic.realm" "$(user "realm: '', secretRef: { name: shop-users }")"
refused "an AuthPolicy's user of a realm of 129 characters" "spec.basic.realm" "$(user "realm: '$(printf 'r%.0s' $(seq 129))', secretRef: { name: shop-users }")"
refused "an AuthPolicy's realm holding a double quote" "spec.basic.realm" "$(user "realm: 'say \"hi\"', secretRef: { name: shop-users }")"
refused "an AuthPolicy's realm holding a backslash" "spec.basic.realm" "$(user "realm: 'back\slash', secretRef: { name: shop-users }")"
refused "an AuthPolicy's user of no Secret" "spec.basic.secretRef" "$(user "realm: shop")"
refused "an AuthPolicy's user holding a field it does not know" "unknown field" "$(user "realm: shop, secretRef: { name: shop-users }, hashes: sha")"
refused "an AuthPolicy of no issuer" "spec.jwt.issuers" "$(auth "  targetRefs: [$(target Gateway web)]
  jwt: { issuers: [] }")"
refused "an AuthPolicy of 17 issuers" "spec.jwt.issuers" "$(auth "  targetRefs: [$(target Gateway web)]
  jwt: { issuers: [$(issuers 17)] }")"
refused "an AuthPolicy naming an issuer twice" "Duplicate value" "$(auth "  targetRefs: [$(target Gateway web)]
  jwt: { issuers: [$(issuers 1), $(issuers 1)] }")"
refused "an AuthPolicy's empty issuer" "spec.jwt.issuers[0].issuer" "$(auth "  targetRefs: [$(target Gateway web)]
  jwt: { issuers: [{ issuer: '', jwks: { inline: '{}' } }] }")"
refused "an AuthPolicy's issuer of no key set" "spec.jwt.issuers[0].jwks" "$(auth "  targetRefs: [$(target Gateway web)]
  jwt: { issuers: [{ issuer: 'https://idp.example/' }] }")"
refused "an AuthPolicy's empty key set" "spec.jwt.issuers[0].jwks.inline" "$(auth "  targetRefs: [$(target Gateway web)]
  jwt: { issuers: [{ issuer: 'https://idp.example/', jwks: { inline: '' } }] }")"
# `fetched <uri>`: an AuthPolicy whose issuer's key set is fetched from `uri`.
fetched() {
    auth "  targetRefs: [$(target Gateway web)]
  jwt: { issuers: [{ issuer: 'https://idp.example/', jwks: { uri: '$1' } }] }"
}
admitted "an AuthPolicy of a key set fetched" "$(fetched 'https://idp.example/.well-known/jwks.json?v=2')"
admitted "an AuthPolicy of a key set fetched from an address and port" "$(fetched 'https://10.0.0.5:8443/keys')"
refused "an AuthPolicy of a key set inline and fetched" "exactly one of the two" "$(auth "  targetRefs: [$(target Gateway web)]
  jwt: { issuers: [{ issuer: 'https://idp.example/', jwks: { inline: '{}', uri: 'https://idp.example/keys' } }] }")"
refused "an AuthPolicy of a key set neither inline nor fetched" "exactly one of the two" "$(auth "  targetRefs: [$(target Gateway web)]
  jwt: { issuers: [{ issuer: 'https://idp.example/', jwks: {} }] }")"
# `fetched_over <uri> <plainHttp>`: the same, its plainHttp `plainHttp`.
fetched_over() {
    auth "  targetRefs: [$(target Gateway web)]
  jwt: { issuers: [{ issuer: 'https://idp.example/', jwks: { uri: '$1', plainHttp: $2 } }] }"
}
admitted "an AuthPolicy fetching over plain http, plainHttp Allow" "$(fetched_over 'http://keycloak.auth.svc/certs' Allow)"
admitted "an AuthPolicy fetching over https, plainHttp Allow beside it" "$(fetched_over 'https://idp.example/keys' Allow)"
refused "an AuthPolicy fetching over plain http without plainHttp Allow" "an http uri needs plainHttp Allow" "$(fetched 'http://idp.example/keys')"
refused "an AuthPolicy's plainHttp of another value" "spec.jwt.issuers[0].jwks.plainHttp" "$(fetched_over 'http://idp.example/keys' Yes)"
refused "an AuthPolicy fetching from a URL of another scheme" "an https or http URL" "$(fetched 'ftp://idp.example/keys')"
refused "an AuthPolicy fetching from a URL naming a user" "an https or http URL" "$(fetched 'https://me@idp.example/keys')"
refused "an AuthPolicy fetching from a URL of a fragment" "an https or http URL" "$(fetched 'https://idp.example/keys#k1')"
refused "an AuthPolicy fetching from no URL" "an https or http URL" "$(fetched 'https://')"
refused "an AuthPolicy naming an audience twice" "Duplicate value" "$(auth "  targetRefs: [$(target Gateway web)]
  jwt: { issuers: [{ issuer: 'https://idp.example/', audiences: [shop, shop], jwks: { inline: '{}' } }] }")"
refused "an AuthPolicy of 65 audiences" "spec.jwt.issuers[0].audiences" "$(auth "  targetRefs: [$(target Gateway web)]
  jwt: { issuers: [{ issuer: 'https://idp.example/', audiences: [$(seq -s, -f 'a%g' 1 65)], jwks: { inline: '{}' } }] }")"
# An external service, alone or beside the rest (#743): `external <fields>`, an AuthPolicy
# on an HTTPRoute asking a service of `fields`.
external() {
    auth "  targetRefs: [$(target HTTPRoute shop)]
  external: { $1 }"
}
admitted "an AuthPolicy asking a service over HTTP" "$(external "protocol: HTTP, backendRef: { name: authz, port: 9001 }, timeoutMs: 500, http: { path: /check, allowedHeaders: [X-Tenant], allowedResponseHeaders: [x-account] }, forwardBody: { maxSize: 65536 }")"
admitted "an AuthPolicy asking a service of another namespace over gRPC" "$(external "protocol: GRPC, backendRef: { name: authz, namespace: auth, port: 9001 }, grpc: { allowedHeaders: [authorization] }")"
admitted "an AuthPolicy asking a service beside a token and a client certificate" "$(auth "  targetRefs: [$(target HTTPRoute shop)]
  clientCertificate: {}
$jwt
  external: { protocol: GRPC, backendRef: { name: authz, port: 9001 }, grpc: {} }")"
refused "an AuthPolicy asking a service beside anonymous" "says \`anonymous\` alone" "$(auth "  targetRefs: [$(target HTTPRoute shop)]
  anonymous: {}
  external: { protocol: HTTP, backendRef: { name: authz, port: 9001 }, http: {} }")"
refused "a service over gRPC of no grpc" "grpc must be specified" "$(external "protocol: GRPC, backendRef: { name: authz, port: 9001 }")"
refused "a service over HTTP of no http" "http must be specified" "$(external "protocol: HTTP, backendRef: { name: authz, port: 9001 }")"
refused "a service over HTTP of grpc" "protocol must be 'GRPC' when grpc is set" "$(external "protocol: HTTP, backendRef: { name: authz, port: 9001 }, http: {}, grpc: {}")"
refused "a service over another protocol" "spec.external.protocol" "$(external "protocol: LDAP, backendRef: { name: authz, port: 9001 }")"
refused "a service of no backendRef" "spec.external.backendRef" "$(external "protocol: HTTP, http: {}")"
refused "a service's Service of no port" "Must have port for Service reference" "$(external "protocol: HTTP, backendRef: { name: authz }, http: {}")"
refused "a service sent more of a body than may be held" "spec.external.forwardBody.maxSize" "$(external "protocol: HTTP, backendRef: { name: authz, port: 9001 }, http: {}, forwardBody: { maxSize: 65537 }")"
refused "a service sent less than no body" "spec.external.forwardBody.maxSize" "$(external "protocol: HTTP, backendRef: { name: authz, port: 9001 }, http: {}, forwardBody: { maxSize: -1 }")"
refused "a service waited for no time" "spec.external.timeoutMs" "$(external "protocol: HTTP, backendRef: { name: authz, port: 9001 }, http: {}, timeoutMs: 0")"
refused "a service's path of no leading /" "a path starts with /" "$(external "protocol: HTTP, backendRef: { name: authz, port: 9001 }, http: { path: check }")"
refused "a service's path ending in /" "a path starts with /" "$(external "protocol: HTTP, backendRef: { name: authz, port: 9001 }, http: { path: /check/ }")"
refused "a service's path holding a space" "spec.external.http.path" "$(external "protocol: HTTP, backendRef: { name: authz, port: 9001 }, http: { path: '/a b' }")"
refused "a service sent a header that is no field name" "spec.external.http.allowedHeaders[0]" "$(external "protocol: HTTP, backendRef: { name: authz, port: 9001 }, http: { allowedHeaders: ['x y'] }")"
refused "a service sent a header twice" "Duplicate value" "$(external "protocol: HTTP, backendRef: { name: authz, port: 9001 }, http: { allowedHeaders: [x-a, x-a] }")"
refused "a service sent 65 headers" "spec.external.grpc.allowedHeaders" "$(external "protocol: GRPC, backendRef: { name: authz, port: 9001 }, grpc: { allowedHeaders: [$(seq -s, -f 'x-%g' 1 65)] } ")"
refused "a service holding a field it does not know" "unknown field" "$(external "protocol: HTTP, backendRef: { name: authz, port: 9001 }, http: {}, failOpen: true")"

# What a RoutePolicy's rules admit and refuse: `routed <spec>`, a policy of `spec`'s fields,
# each line indented as spec's.
routed() {
    printf 'apiVersion: gateway.edgerush.dev/v1alpha1\nkind: RoutePolicy\nmetadata: { name: shop, namespace: edge }\nspec:\n%s\n' "$1"
}
# `types <n>`: `n` content types.
types() { seq -s, -f 'text/t%g' "$1"; }
admitted "a RoutePolicy on a Gateway, of every default" "$(routed "  targetRefs: [$(target Gateway web)]
  compression: {}")"
admitted "a RoutePolicy on two listeners" "$(routed "  targetRefs: [$(target Gateway web http), $(target Gateway web https)]
  compression: {}")"
admitted "a RoutePolicy on a ListenerSet" "$(routed "  targetRefs: [$(target ListenerSet team)]
  compression: {}")"
admitted "a RoutePolicy on a ListenerSet's listener" "$(routed "  targetRefs: [$(target ListenerSet team http)]
  compression: {}")"
admitted "a RoutePolicy on two HTTPRoutes" "$(routed "  targetRefs: [$(target HTTPRoute shop), $(target HTTPRoute blog)]
  compression: {}")"
admitted "a RoutePolicy on an HTTPRoute's rule" "$(routed "  targetRefs: [$(target HTTPRoute shop checkout)]
  compression: {}")"
admitted "a RoutePolicy on an Ingress" "$(routed "  targetRefs: [$(target Ingress shop)]
  compression: {}")"
admitted "a RoutePolicy of 16 targets" "$(routed "  targetRefs: [$(routes 16)]
  compression: {}")"
admitted "a RoutePolicy's compression of its own types and length" "$(routed "  targetRefs: [$(target Gateway web)]
  compression: { contentTypes: [text/html, application/vnd.api+json, text/event-stream], minLength: 0 }")"
admitted "a RoutePolicy's compression of 64 types" "$(routed "  targetRefs: [$(target Gateway web)]
  compression: { contentTypes: [$(types 64)] }")"
admitted "a RoutePolicy's compression disabled" "$(routed "  targetRefs: [$(target Gateway web)]
  compression: { disabled: true }")"
admitted "a RoutePolicy's compression not disabled, of its own length" "$(routed "  targetRefs: [$(target Gateway web)]
  compression: { disabled: false, minLength: 100 }")"
refused "a RoutePolicy of no target" "spec.targetRefs" "$(routed "  targetRefs: []
  compression: {}")"
refused "a RoutePolicy naming no targets" "spec.targetRefs" "$(routed "  compression: {}")"
refused "a RoutePolicy of 17 targets" "spec.targetRefs" "$(routed "  targetRefs: [$(routes 17)]
  compression: {}")"
refused "a RoutePolicy on a GRPCRoute" "a target is a Gateway, ListenerSet or HTTPRoute" "$(routed "  targetRefs: [$(target GRPCRoute orders)]
  compression: {}")"
refused "a RoutePolicy on a Service" "a target is a Gateway, ListenerSet or HTTPRoute" "$(routed "  targetRefs: [{ group: '', kind: Service, name: shop }]
  compression: {}")"
refused "a RoutePolicy on an Ingress of Gateway API's group" "a target is a Gateway, ListenerSet or HTTPRoute" "$(routed "  targetRefs: [{ group: gateway.networking.k8s.io, kind: Ingress, name: shop }]
  compression: {}")"
refused "a RoutePolicy on a Gateway and a route" "of one level" "$(routed "  targetRefs: [$(target Gateway web), $(target HTTPRoute shop)]
  compression: {}")"
refused "a RoutePolicy on a Gateway and a ListenerSet" "of one level" "$(routed "  targetRefs: [$(target Gateway web), $(target ListenerSet team)]
  compression: {}")"
refused "a RoutePolicy on a route and an Ingress" "of one level" "$(routed "  targetRefs: [$(target HTTPRoute shop), $(target Ingress shop)]
  compression: {}")"
refused "a RoutePolicy on a rule and a route" "name a section, or none" "$(routed "  targetRefs: [$(target HTTPRoute shop checkout), $(target HTTPRoute blog)]
  compression: {}")"
refused "a RoutePolicy naming a target twice" "named once" "$(routed "  targetRefs: [$(target HTTPRoute shop), $(target HTTPRoute shop)]
  compression: {}")"
refused "a RoutePolicy naming an Ingress's section" "an Ingress has no sections" "$(routed "  targetRefs: [$(target Ingress shop rule)]
  compression: {}")"
refused "a RoutePolicy stating nothing" "at least one setting" "$(routed "  targetRefs: [$(target Gateway web)]")"
refused "a RoutePolicy's compression disabled, of its own length" "disabled stands alone" "$(routed "  targetRefs: [$(target Gateway web)]
  compression: { disabled: true, minLength: 5 }")"
refused "a RoutePolicy's compression disabled, of its own types" "disabled stands alone" "$(routed "  targetRefs: [$(target Gateway web)]
  compression: { disabled: true, contentTypes: [text/html] }")"
refused "a RoutePolicy's compression of no type" "spec.compression.contentTypes" "$(routed "  targetRefs: [$(target Gateway web)]
  compression: { contentTypes: [] }")"
refused "a RoutePolicy's compression of 65 types" "spec.compression.contentTypes" "$(routed "  targetRefs: [$(target Gateway web)]
  compression: { contentTypes: [$(types 65)] }")"
refused "a RoutePolicy's compression of a wildcard type" "spec.compression.contentTypes[0]" "$(routed "  targetRefs: [$(target Gateway web)]
  compression: { contentTypes: ['text/*'] }")"
refused "a RoutePolicy's compression of a type in upper case" "spec.compression.contentTypes[0]" "$(routed "  targetRefs: [$(target Gateway web)]
  compression: { contentTypes: [Text/HTML] }")"
refused "a RoutePolicy's compression of a type with a parameter" "spec.compression.contentTypes[0]" "$(routed "  targetRefs: [$(target Gateway web)]
  compression: { contentTypes: ['text/html; charset=utf-8'] }")"
refused "a RoutePolicy's compression of gRPC's type" "never compressed whole" "$(routed "  targetRefs: [$(target Gateway web)]
  compression: { contentTypes: [application/grpc+proto] }")"
refused "a RoutePolicy's compression of one type twice" "Duplicate value" "$(routed "  targetRefs: [$(target Gateway web)]
  compression: { contentTypes: [text/html, text/html] }")"
refused "a RoutePolicy's compression of a length below 0" "spec.compression.minLength" "$(routed "  targetRefs: [$(target Gateway web)]
  compression: { minLength: -1 }")"
refused "a RoutePolicy's compression holding a field it does not know" "unknown field" "$(routed "  targetRefs: [$(target Gateway web)]
  compression: { level: 9 }")"

# What an AccessPolicy's rules admit and refuse: `reaching <spec>`, a policy of `spec`'s
# fields, and `ranges <n>`, n ranges, no two of one.
reaching() {
    printf 'apiVersion: gateway.edgerush.dev/v1alpha1\nkind: AccessPolicy\nmetadata: { name: office, namespace: edge }\nspec:\n%s\n' "$1"
}
ranges() {
    seq 0 $(($1 - 1)) | awk '{ printf "%s2001:db8:%x:ffff:ffff:ffff:ffff:0/112", sep, $1; sep = "\", \"" }' | sed 's/^/"/; s/$/"/'
}
office='  allow: [203.0.113.0/24, "2001:db8::/32"]'
admitted "an AccessPolicy on a Gateway" "$(reaching "  targetRefs: [$(target Gateway web)]
$office")"
admitted "an AccessPolicy on two listeners" "$(reaching "  targetRefs: [$(target Gateway web http), $(target Gateway web https)]
$office")"
admitted "an AccessPolicy on a ListenerSet's listener" "$(reaching "  targetRefs: [$(target ListenerSet team http)]
$office")"
admitted "an AccessPolicy on a route of each kind" "$(reaching "  targetRefs: [$(target HTTPRoute shop), $(target GRPCRoute orders), $(target TCPRoute db), $(target TLSRoute sealed), $(target UDPRoute dns)]
$office")"
admitted "an AccessPolicy on a rule of an HTTPRoute and one of a GRPCRoute" "$(reaching "  targetRefs: [$(target HTTPRoute shop checkout), $(target GRPCRoute orders place)]
$office")"
admitted "an AccessPolicy on an Ingress" "$(reaching "  targetRefs: [$(target Ingress shop)]
$office")"
admitted "an AccessPolicy of 16 targets" "$(reaching "  targetRefs: [$(routes 16)]
$office")"
admitted "an AccessPolicy of deny alone" "$(reaching "  targetRefs: [$(target Gateway web)]
  deny: [192.0.2.1/32]")"
admitted "an AccessPolicy allowing every address" "$(reaching "  targetRefs: [$(target HTTPRoute shop)]
  allow: [0.0.0.0/0, '::/0']")"
admitted "an AccessPolicy of 1,024 ranges in each list" "$(reaching "  targetRefs: [$(target Gateway web)]
  allow: [$(ranges 1024)]
  deny: [$(ranges 1024)]")"
refused "an AccessPolicy of 1,025 ranges" "spec.allow" "$(reaching "  targetRefs: [$(target Gateway web)]
  allow: [$(ranges 1025)]")"
refused "an AccessPolicy of no target" "spec.targetRefs" "$(reaching "  targetRefs: []
$office")"
refused "an AccessPolicy of 17 targets" "spec.targetRefs" "$(reaching "  targetRefs: [$(routes 17)]
$office")"
refused "an AccessPolicy on a Service" "a target is a Gateway, ListenerSet" "$(reaching "  targetRefs: [{ group: '', kind: Service, name: shop }]
$office")"
refused "an AccessPolicy on an Ingress of Gateway API's group" "a target is a Gateway, ListenerSet" "$(reaching "  targetRefs: [{ group: gateway.networking.k8s.io, kind: Ingress, name: shop }]
$office")"
refused "an AccessPolicy on a Gateway and a route" "of one level" "$(reaching "  targetRefs: [$(target Gateway web), $(target HTTPRoute shop)]
$office")"
refused "an AccessPolicy on a TCPRoute and an Ingress" "of one level" "$(reaching "  targetRefs: [$(target TCPRoute db), $(target Ingress shop)]
$office")"
refused "an AccessPolicy on a rule and a route" "name a section, or none" "$(reaching "  targetRefs: [$(target HTTPRoute shop checkout), $(target HTTPRoute blog)]
$office")"
refused "an AccessPolicy naming a target twice" "named once" "$(reaching "  targetRefs: [$(target TCPRoute db), $(target TCPRoute db)]
$office")"
for kind in Ingress TCPRoute TLSRoute UDPRoute; do
    refused "an AccessPolicy naming a section of a $kind" "have no sections to name" "$(reaching "  targetRefs: [$(target "$kind" shop rule)]
$office")"
done
refused "an AccessPolicy of neither allow nor deny" "allow, deny or both" "$(reaching "  targetRefs: [$(target Gateway web)]")"
refused "an AccessPolicy of an empty allow" "spec.allow" "$(reaching "  targetRefs: [$(target Gateway web)]
  allow: []")"
for range in 10.1.2.3/8 10.0.0.1 10.0.0.0/33 ::ffff:10.0.0.0/104 office.example; do
    refused "an AccessPolicy allowing $range" "a range is written as an address" "$(reaching "  targetRefs: [$(target Gateway web)]
  allow: ['$range']")"
    refused "an AccessPolicy denying $range" "a range is written as an address" "$(reaching "  targetRefs: [$(target Gateway web)]
  deny: ['$range']")"
done
refused "an AccessPolicy holding a field it does not know" "unknown field" "$(reaching "  targetRefs: [$(target Gateway web)]
$office
  log: true")"

# What a TrafficPolicy's rules admit and refuse: `sent <spec>`, a policy of `spec`'s fields,
# each line indented as spec's; `kept <persistence>`, one on Service shop of that
# sessionPersistence.
sent() {
    printf 'apiVersion: gateway.edgerush.dev/v1alpha1\nkind: TrafficPolicy\nmetadata: { name: shop, namespace: edge }\nspec:\n%s\n' "$1"
}
kept() { sent "  targetRefs: [$(whole shop)]
  sessionPersistence: $1"; }
whole() { printf "{ group: '', kind: Service, name: %s }" "$1"; }
# `services <n>`: `n` Services, no two alike.
services() { local n; for n in $(seq "$1"); do printf '%s, ' "$(whole "s$n")"; done; }
admitted "a TrafficPolicy on a Service, of every default" "$(kept '{ cookie: {} }')"
admitted "a TrafficPolicy of 16 targets" "$(sent "  targetRefs: [$(services 16)]
  sessionPersistence: { cookie: {} }")"
admitted "a TrafficPolicy's cookie of its own name and path" "$(kept '{ type: Cookie, cookie: { name: cart, path: /cart } }')"
admitted "a TrafficPolicy's cookie for the browser's session" "$(kept '{ cookie: { lifetimeType: Session } }')"
admitted "a TrafficPolicy's Permanent cookie" "$(kept '{ absoluteTimeout: 1h30m, cookie: { lifetimeType: Permanent } }')"
admitted "a TrafficPolicy's Permanent cookie of the longest time" "$(kept '{ absoluteTimeout: 99999h, cookie: { lifetimeType: Permanent } }')"
refused "a TrafficPolicy of no target" "spec.targetRefs" "$(sent "  targetRefs: []
  sessionPersistence: { cookie: {} }")"
refused "a TrafficPolicy naming no targets" "spec.targetRefs" "$(sent "  sessionPersistence: { cookie: {} }")"
refused "a TrafficPolicy of 17 targets" "spec.targetRefs" "$(sent "  targetRefs: [$(services 17)]
  sessionPersistence: { cookie: {} }")"
refused "a TrafficPolicy on an HTTPRoute" "a target is a Service" "$(sent "  targetRefs: [$(target HTTPRoute shop)]
  sessionPersistence: { cookie: {} }")"
refused "a TrafficPolicy on a Service of another group" "a target is a Service" "$(sent "  targetRefs: [{ group: example.com, kind: Service, name: shop }]
  sessionPersistence: { cookie: {} }")"
refused "a TrafficPolicy naming a Service's port" "unknown field" "$(sent "  targetRefs: [{ group: '', kind: Service, name: shop, sectionName: http }]
  sessionPersistence: { cookie: {} }")"
refused "a TrafficPolicy naming a target twice" "named once" "$(sent "  targetRefs: [$(whole shop), $(whole shop)]
  sessionPersistence: { cookie: {} }")"
refused "a TrafficPolicy stating nothing" "at least one setting" "$(sent "  targetRefs: [$(whole shop)]")"
refused "a TrafficPolicy's persistence of no cookie" "spec.sessionPersistence.cookie" "$(kept '{}')"
refused "a TrafficPolicy's persistence by a header" "spec.sessionPersistence.type" "$(kept '{ type: Header, cookie: {} }')"
refused "a TrafficPolicy's cookie of a name with a space" "spec.sessionPersistence.cookie.name" "$(kept '{ cookie: { name: "a b" } }')"
refused "a TrafficPolicy's cookie of no name" "spec.sessionPersistence.cookie.name" "$(kept '{ cookie: { name: "" } }')"
refused "a TrafficPolicy's cookie of a path that is none" "spec.sessionPersistence.cookie.path" "$(kept '{ cookie: { path: cart } }')"
refused "a TrafficPolicy's cookie of a path with an attribute" "spec.sessionPersistence.cookie.path" "$(kept '{ cookie: { path: "/; Domain=example.com" } }')"
refused "a TrafficPolicy's Permanent cookie of no time" "needs an absoluteTimeout" "$(kept '{ cookie: { lifetimeType: Permanent } }')"
refused "a TrafficPolicy's time of a cookie of no lifetime stated" "a Permanent cookie's alone" "$(kept '{ absoluteTimeout: 1h, cookie: {} }')"
refused "a TrafficPolicy's time of a Session cookie" "a Permanent cookie's alone" "$(kept '{ absoluteTimeout: 1h, cookie: { lifetimeType: Session } }')"
refused "a TrafficPolicy's time that is none" "spec.sessionPersistence.absoluteTimeout" "$(kept '{ absoluteTimeout: soon, cookie: { lifetimeType: Permanent } }')"
refused "a TrafficPolicy's time in parts of a second" "spec.sessionPersistence.absoluteTimeout" "$(kept '{ absoluteTimeout: 1500ms, cookie: { lifetimeType: Permanent } }')"
refused "a TrafficPolicy's time of zero" "longer than zero" "$(kept '{ absoluteTimeout: 0s, cookie: { lifetimeType: Permanent } }')"
refused "a TrafficPolicy's time too long" "at most 99999h" "$(kept '{ absoluteTimeout: 99999h1s, cookie: { lifetimeType: Permanent } }')"
hashed() { sent "  targetRefs: [$(whole shop)]
  loadBalancing: { consistentHash: $1 }"; }
admitted "a TrafficPolicy's hash by a header" "$(hashed '{ type: Header, header: { name: X-Tenant-Id } }')"
admitted "a TrafficPolicy's hash by a query parameter" "$(hashed '{ type: QueryParameter, queryParameter: { name: "room id" } }')"
admitted "a TrafficPolicy's hash by the client" "$(hashed '{ type: Client }')"
admitted "a TrafficPolicy of a hash and persistence" "$(hashed '{ type: Client }')
  sessionPersistence: { cookie: {} }"
refused "a TrafficPolicy's load balancing of nothing" "loadBalancing states consistentHash or slowStart" "$(sent "  targetRefs: [$(whole shop)]
  loadBalancing: {}")"
refused "a TrafficPolicy's hash of no type" "spec.loadBalancing.consistentHash.type" "$(hashed '{ header: { name: a } }')"
refused "a TrafficPolicy's hash by a cookie" "spec.loadBalancing.consistentHash.type" "$(hashed '{ type: Cookie }')"
refused "a TrafficPolicy's hash by a header not named" "header must be stated with type Header" "$(hashed '{ type: Header }')"
refused "a TrafficPolicy's hash by the client and a header" "header must be stated with type Header" "$(hashed '{ type: Client, header: { name: a } }')"
refused "a TrafficPolicy's hash by a query parameter not named" "queryParameter must be stated with type QueryParameter" "$(hashed '{ type: QueryParameter }')"
refused "a TrafficPolicy's hash by a header and a query parameter" "queryParameter must be stated with type QueryParameter" "$(hashed '{ type: Header, header: { name: a }, queryParameter: { name: a } }')"
refused "a TrafficPolicy's hash by a header no request can have" "spec.loadBalancing.consistentHash.header.name" "$(hashed '{ type: Header, header: { name: "a b" } }')"
refused "a TrafficPolicy's hash by a query parameter of no name" "spec.loadBalancing.consistentHash.queryParameter.name" "$(hashed '{ type: QueryParameter, queryParameter: { name: "" } }')"
slowed() { sent "  targetRefs: [$(whole shop)]
  loadBalancing: { slowStart: $1 }"; }
admitted "a TrafficPolicy's slow start" "$(slowed '{ window: 30s }')"
admitted "a TrafficPolicy's slow start of the finest window" "$(slowed '{ window: 1h2m3s4ms }')"
refused "a TrafficPolicy's slow start of no window" "spec.loadBalancing.slowStart.window" "$(slowed '{}')"
refused "a TrafficPolicy's slow start of a window of zero" "window must be longer than zero" "$(slowed '{ window: 0s }')"
refused "a TrafficPolicy's slow start of a window that is none" "spec.loadBalancing.slowStart.window" "$(slowed '{ window: soon }')"
refused "a TrafficPolicy's slow start beside a hash" "slowStart cannot be stated beside consistentHash" "$(sent "  targetRefs: [$(whole shop)]
  loadBalancing: { slowStart: { window: 30s }, consistentHash: { type: Client } }")"
headed() { sent "  targetRefs: [$(whole shop)]
  proxyProtocol: $1"; }
admitted "a TrafficPolicy's PROXY protocol header of version 1" "$(headed '{ version: V1 }')"
admitted "a TrafficPolicy's PROXY protocol header of version 2" "$(headed '{ version: V2 }')"
refused "a TrafficPolicy's PROXY protocol header of no version" "spec.proxyProtocol.version" "$(headed '{}')"
refused "a TrafficPolicy's PROXY protocol header of a version there is not" "spec.proxyProtocol.version" "$(headed '{ version: V3 }')"
checked() { sent "  targetRefs: [$(whole shop)]
  healthCheck: $1"; }
admitted "a TrafficPolicy's check by HTTP" "$(checked '{ http: { path: /healthz } }')"
admitted "a TrafficPolicy's check by gRPC, of the server and of a service" "$(checked '{ grpc: {} }')
---
$(checked '{ grpc: { service: helloworld.Greeter } }')"
admitted "a TrafficPolicy's check by TCP" "$(checked '{ tcp: {} }')"
admitted "a TrafficPolicy's check with everything stated" "$(checked '{ interval: 1m, timeout: 1m, unhealthyThreshold: 1, healthyThreshold: 1, port: 65535, http: { path: "/up?deep=1" } }')"
admitted "a TrafficPolicy's check more often than its timeout left out" "$(checked '{ interval: 1s, tcp: {} }')"
refused "a TrafficPolicy's check of nothing" "states one of http, grpc and tcp" "$(checked '{}')"
refused "a TrafficPolicy's check by HTTP and TCP" "states one of http, grpc and tcp" "$(checked '{ http: { path: / }, tcp: {} }')"
refused "a TrafficPolicy's check by HTTP of no path" "spec.healthCheck.http.path" "$(checked '{ http: {} }')"
refused "a TrafficPolicy's check of a path that is none" "spec.healthCheck.http.path" "$(checked '{ http: { path: healthz } }')"
refused "a TrafficPolicy's check of a path with a space" "spec.healthCheck.http.path" "$(checked '{ http: { path: "/a b" } }')"
refused "a TrafficPolicy's check of a port of 0" "spec.healthCheck.port" "$(checked '{ port: 0, tcp: {} }')"
refused "a TrafficPolicy's check of a port there is not" "spec.healthCheck.port" "$(checked '{ port: 65536, tcp: {} }')"
refused "a TrafficPolicy's check at an interval of zero" "interval must be longer than zero" "$(checked '{ interval: 0s, tcp: {} }')"
refused "a TrafficPolicy's check at an interval in parts of a second" "spec.healthCheck.interval" "$(checked '{ interval: 500ms, tcp: {} }')"
refused "a TrafficPolicy's check with a timeout of zero" "timeout must be longer than zero" "$(checked '{ timeout: 0s, tcp: {} }')"
refused "a TrafficPolicy's check with a timeout past its interval" "timeout cannot be longer than interval" "$(checked '{ interval: 5s, timeout: 6s, tcp: {} }')"
refused "a TrafficPolicy's check with a timeout past the interval left out" "timeout cannot be longer than interval" "$(checked '{ timeout: 6s, tcp: {} }')"
refused "a TrafficPolicy's check of a threshold of 0" "spec.healthCheck.unhealthyThreshold" "$(checked '{ unhealthyThreshold: 0, tcp: {} }')"
refused "a TrafficPolicy's check over TLS" "unknown field" "$(checked '{ port: 8443, scheme: HTTPS, http: { path: / } }')"
bounded() { sent "  targetRefs: [$(whole shop)]
  protection: $1"; }
admitted "a TrafficPolicy's protection of a bound alone" "$(bounded '{ maxInFlightPerPod: 1 }')"
admitted "a TrafficPolicy's protection of the highest bound" "$(bounded '{ maxInFlightPerPod: 2147483647 }')"
admitted "a TrafficPolicy's protection with a queue" "$(bounded '{ maxInFlightPerPod: 20, queue: { size: 100, timeout: 1m2s500ms } }')"
admitted "a TrafficPolicy of every setting" "$(bounded '{ maxInFlightPerPod: 20 }')
  loadBalancing: { consistentHash: { type: Client } }
  healthCheck: { port: 8081, http: { path: /healthz } }
  proxyProtocol: { version: V2 }
  sessionPersistence: { cookie: {} }"
refused "a TrafficPolicy's protection of nothing" "spec.protection.maxInFlightPerPod" "$(bounded '{}')"
refused "a TrafficPolicy's protection of no request at all" "spec.protection.maxInFlightPerPod" "$(bounded '{ maxInFlightPerPod: 0 }')"
refused "a TrafficPolicy's protection of a bound too high" "spec.protection.maxInFlightPerPod" "$(bounded '{ maxInFlightPerPod: 2147483648 }')"
refused "a TrafficPolicy's protection of a bound in words" "spec.protection.maxInFlightPerPod" "$(bounded '{ maxInFlightPerPod: lots }')"
refused "a TrafficPolicy's queue without a bound" "spec.protection.maxInFlightPerPod" "$(bounded '{ queue: { size: 10, timeout: 2s } }')"
refused "a TrafficPolicy's queue of no size" "spec.protection.queue.size" "$(bounded '{ maxInFlightPerPod: 20, queue: { timeout: 2s } }')"
refused "a TrafficPolicy's queue of size 0" "spec.protection.queue.size" "$(bounded '{ maxInFlightPerPod: 20, queue: { size: 0, timeout: 2s } }')"
refused "a TrafficPolicy's queue of no timeout" "spec.protection.queue.timeout" "$(bounded '{ maxInFlightPerPod: 20, queue: { size: 10 } }')"
refused "a TrafficPolicy's queue of a timeout of zero" "timeout must be longer than zero" "$(bounded '{ maxInFlightPerPod: 20, queue: { size: 10, timeout: 0s } }')"
refused "a TrafficPolicy's queue of a timeout that is none" "spec.protection.queue.timeout" "$(bounded '{ maxInFlightPerPod: 20, queue: { size: 10, timeout: soon } }')"
refused "a TrafficPolicy's protection mistyped" "unknown field" "$(bounded '{ maxInFlightPerPod: 20, maxInflightPerPod: 20 }')"
refused "a TrafficPolicy's persistence holding a field it does not know" "unknown field" "$(kept '{ sessionName: cart, cookie: {} }')"

# What a Filter's rules admit and refuse: `filter <spec>`, one of that spec.
filter() {
    printf 'apiVersion: gateway.edgerush.dev/v1alpha1\nkind: Filter\nmetadata: { name: shop, namespace: edge }\nspec: %s\n' "$1"
}
admitted "a Filter that bridges grpc-web" "$(filter '{ grpcWeb: {} }')"
admitted "a Filter of CORS" "$(filter '{ cors: { allowOrigins: ["https://app.example"], allowHeaders: [x-grpc-web], exposeHeaders: [grpc-status], allowCredentials: true } }')"
refused "a Filter of two settings" "exactly one setting" "$(filter '{ grpcWeb: {}, cors: { allowOrigins: ["*"] } }')"
refused "a Filter's CORS of an origin of no scheme" "spec.cors.allowOrigins" "$(filter '{ cors: { allowOrigins: [app.example] } }')"
refused "a Filter's CORS of every origin beside one" "AllowOrigins cannot contain" "$(filter '{ cors: { allowOrigins: ["*", "https://app.example"] } }')"
refused "a Filter stating nothing" "exactly one setting" "$(filter '{}')"
refused "a Filter's bridge of a field it does not know" "unknown field" "$(filter '{ grpcWeb: { text: true } }')"
refused "a Filter of a filter Gateway API has" "unknown field" "$(filter '{ grpcWeb: {}, requestHeaderModifier: { remove: [x-a] } }')"
refused "a Filter of no spec" "spec" "apiVersion: gateway.edgerush.dev/v1alpha1
kind: Filter
metadata: { name: shop, namespace: edge }"

# A rule on a change: made, then changed.
k apply -f - <<<"$(data_plane public '  ingress: { httpPort: 80, httpsPort: 443 }
  service: { loadBalancerClass: example.com/lb }')" >/dev/null
refused "a LoadBalancer's class changed" "loadBalancerClass is fixed" "$(data_plane public '  ingress: { httpPort: 80, httpsPort: 443 }
  service: { loadBalancerClass: example.com/other }')"
admitted "a LoadBalancer's other fields changed" "$(data_plane public '  ingress: { httpPort: 80, httpsPort: 443 }
  service: { loadBalancerClass: example.com/lb, annotations: { a: b } }')"
k delete dataplane -n edge public >/dev/null
k apply -f - <<<"$(serving '{ shards: 64 }')" >/dev/null
refused "a rate-limiting service's shards changed" "shards is fixed" "$(serving '{ shards: 128 }')"
refused "a rate-limiting service's shards left to their default" "shards is fixed" "$(serving '{}')"
admitted "a rate-limiting service's other fields changed" "$(serving '{ shards: 64, replicas: 5, copies: 1 }')"
k apply -f - <<<"$(control_plane payments)" >/dev/null
[ -z "$(k get controlplane -n edge payments -o jsonpath='{.spec.rateLimiting}')" ] \
    || fail "a rate-limiting service is not dropped"
admitted "a rate-limiting service declared again, of other shards" "$(serving '{ shards: 128 }')"

# The control plane's naming of the service's pods, in the ControlPlane's status: a member
# id of 64 bits read back as it was written. Each naming after the first replaces the one
# there whole, as the control plane writes it.
naming() {
    k patch controlplane -n edge payments --subresource=status --type json \
        -p "[{\"op\":\"add\",\"path\":\"/status/rateLimiting/naming\",\"value\":$1}]" 2>&1
}
named='{"generation":3,"latest":{"term":12884901888,"version":7},"named":[{"address":"10.0.0.7:7000","member":"9223372036854775807"},{"address":"[2001:db8::7]:7000","member":"0"}]}'
out=$(k patch controlplane -n edge payments --subresource=status --type merge \
    -p "{\"status\":{\"rateLimiting\":{\"naming\":$named}}}" 2>&1) || fail "a naming is refused: $out"
kept=$(k get controlplane -n edge payments -o jsonpath='{.status.rateLimiting.naming}')
[ "$kept" = "$named" ] || fail "a naming written as $named is read back as $kept"
pass "a naming is kept in status as it was written"
for case in \
    'of no generation|{"generation":0,"latest":{"term":0,"version":0},"named":[]}|status.rateLimiting.naming.generation' \
    'of a member id that is no number|{"generation":1,"latest":{"term":0,"version":0},"named":[{"member":"7a","address":"10.0.0.7:7000"}]}|status.rateLimiting.naming.named[0].member' \
    'of a member id with a leading zero|{"generation":1,"latest":{"term":0,"version":0},"named":[{"member":"07","address":"10.0.0.7:7000"}]}|status.rateLimiting.naming.named[0].member' \
    'of no table|{"generation":1,"named":[]}|status.rateLimiting.naming.latest'; do
    IFS='|' read -r what written why <<<"$case"
    out=$(naming "$written") && fail "a naming $what is admitted"
    [[ $out == *"$why"* ]] || fail "a naming $what is refused, but not for \"$why\": $out"
    pass "a naming $what is refused: $why"
done
k delete controlplane -n edge payments >/dev/null

# The admission policy. The control plane's ServiceAccount, as the operator names it, holds
# the Service writes of its own namespace, as the operator binds them.
k create serviceaccount -n edge edgerush-controller-payments >/dev/null
k create rolebinding -n edge planes-test-payments-own \
    --clusterrole edgerush-control-plane-own \
    --serviceaccount edge:edgerush-controller-payments >/dev/null
service() {
    printf 'apiVersion: v1\nkind: Service\nmetadata: { name: public, namespace: edge }\nspec:\n  ports: [{ port: 80 }]\n%s\n' "${1:-}"
}
# Created, not applied: apply reads the Service first, which the role does not allow.
as_control_plane=(--as system:serviceaccount:edge:edgerush-controller-payments)
# A policy just made is taken in by the API server within moments: wait until it refuses.
for _ in $(seq 1 30); do
    if ! k "${as_control_plane[@]}" create --dry-run=server -f - <<<"$(service '  externalIPs: [192.0.2.10]')" >/dev/null 2>&1; then
        break
    fi
    sleep 1
done
out=$(k "${as_control_plane[@]}" create --dry-run=server -f - <<<"$(service '  externalIPs: [192.0.2.10]')" 2>&1) \
    && fail "a Service with externalIPs is admitted from the control plane's ServiceAccount"
[[ $out == *"may hold no externalIPs"* ]] \
    || fail "a Service with externalIPs is refused from the control plane's ServiceAccount, but not by the policy: $out"
pass "a Service with externalIPs is refused from the control plane's ServiceAccount"
out=$(k "${as_control_plane[@]}" create --dry-run=server -f - <<<"$(service)" 2>&1) \
    || fail "a Service without externalIPs is refused from the control plane's ServiceAccount: $out"
pass "a Service without externalIPs is admitted from the control plane's ServiceAccount"
for field in '  type: LoadBalancer
  loadBalancerIP: 192.0.2.10' '  type: ExternalName
  externalName: example.com'; do
    out=$(k "${as_control_plane[@]}" create --dry-run=server -f - <<<"$(service "$field")" 2>&1) &&
        fail "admitted a restricted Service: $field"
    [[ $out == *"neither request a loadBalancerIP"* ]] || fail "unexpected Service refusal: $out"
done
out=$(k create rolebinding -n edge edgerush-controller-payments --clusterrole=view --serviceaccount edge:other --dry-run=server 2>&1) &&
    fail "another writer occupied a controller binding"
[[ $out == *"reserves its controller"* ]] || fail "unexpected binding refusal: $out"
out=$(k create --dry-run=server -f - <<<"$(service '  externalIPs: [192.0.2.10]')" 2>&1) \
    || fail "a Service with externalIPs is refused from the cluster's admin: $out"
pass "a Service with externalIPs is admitted from another"

# The control plane's forming (06 §4): its service's pods read in its own namespace alone,
# never written.
can() { k auth can-i "$@" 2>/dev/null || true; }
for verb in list watch; do
    [ "$(can "$verb" pods -n edge "${as_control_plane[@]}")" = yes ] \
        || fail "the control plane may not $verb its namespace's pods"
done
[ "$(can create pods -n edge "${as_control_plane[@]}")" = no ] \
    || fail "the control plane may create pods"
[ "$(can list pods -n default "${as_control_plane[@]}")" = no ] \
    || fail "the control plane may list the pods of a namespace not its own"
pass "the control plane lists and watches its own namespace's pods alone"
# Its naming applied to its ControlPlane's status as it applies it: server-side, under a
# field manager of its own, as of the version the ControlPlane was read at, so that of two
# replicas that both think they lead the second is refused; and dropped by an apply without
# it, the bundle another manager applied beside it left.
k apply -f - <<<"$(control_plane payments)" >/dev/null
apply_status() {
    local version=""
    [ -n "$3" ] && version=", resourceVersion: \"$3\""
    printf 'apiVersion: gateway.edgerush.dev/v1alpha1\nkind: ControlPlane\nmetadata: { name: payments, namespace: edge%s }\nstatus: %s\n' \
        "$version" "$2" \
        | k apply --server-side --force-conflicts --subresource=status --field-manager "$1" -f - 2>&1
}
out=$(apply_status edgerush-controller '{ authority: { bundle: a-bundle } }' "") \
    || fail "the bundle is refused: $out"
read_at=$(k get controlplane -n edge payments -o jsonpath='{.metadata.resourceVersion}')
first='{ rateLimiting: { naming: { generation: 1, latest: { term: 0, version: 0 }, named: [{ member: "7", address: "10.0.0.7:7000" }] } } }'
second='{ rateLimiting: { naming: { generation: 1, latest: { term: 0, version: 0 }, named: [{ member: "8", address: "10.0.0.8:7000" }] } } }'
out=$(apply_status edgerush-controller-forming "$first" "$read_at") \
    || fail "a naming applied as of the ControlPlane's version is refused: $out"
pass "a naming applied as of the ControlPlane's version is kept"
out=$(apply_status edgerush-controller-forming "$second" "$read_at") \
    && fail "a naming applied as of a version the ControlPlane has moved past is admitted"
[[ $out == *"the object has been modified"* ]] \
    || fail "a naming applied as of a version moved past is refused, but not as a conflict: $out"
[ "$(k get controlplane -n edge payments -o jsonpath='{.status.rateLimiting.naming.named[0].member}')" = 7 ] \
    || fail "a naming refused replaced the one kept"
pass "a naming applied as of a version the ControlPlane has moved past is refused, the one kept left"
out=$(apply_status edgerush-controller-forming '{}' "") \
    || fail "an apply without the naming is refused: $out"
[ -z "$(k get controlplane -n edge payments -o jsonpath='{.status.rateLimiting.naming}')" ] \
    || fail "an apply without the naming does not drop it"
[ "$(k get controlplane -n edge payments -o jsonpath='{.status.authority.bundle}')" = a-bundle ] \
    || fail "the bundle is dropped with the naming"
pass "an apply without the naming drops it, the bundle beside it kept"
k delete controlplane -n edge payments >/dev/null

# The policy beyond its own namespace. Namespace team-gateway holds a DataPlane generated
# for one of its Gateways, and the role the operator binds there for it, to the same
# ServiceAccount.
k create namespace team-gateway >/dev/null
k create rolebinding -n team-gateway planes-test-payments-generated \
    --clusterrole edgerush-control-plane-generated \
    --serviceaccount edge:edgerush-controller-payments >/dev/null
# Mirror the operator's separate per-DataPlane grant. The namespace-wide
# ClusterRole by itself does not let the controller invent proxy names.
k create -f - >/dev/null <<'EOF'
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: { name: planes-test-publish, namespace: team-gateway }
rules:
  - apiGroups: [gateway.edgerush.dev]
    resources: [dataplanes]
    verbs: [publish-clusterip]
    resourceNames: [edgerush-proxy-web-payments]
  - apiGroups: [gateway.edgerush.dev]
    resources: [dataplanes]
    verbs: [issue]
    resourceNames: [edgerush-proxy-web-payments-identity, edgerush-proxy-web-payments-key-secret]
EOF
k create rolebinding -n team-gateway planes-test-publish --role planes-test-publish --serviceaccount edge:edgerush-controller-payments >/dev/null
# A Secret or Service of `namespace`, labelled `labels`, its data or spec `rest`.
labelled() {
    printf 'apiVersion: v1\nkind: %s\nmetadata:\n  name: %s\n  namespace: %s\n  labels: { %s }\n%s\n' \
        "$1" "$2" "$3" "$4" "$5"
}
ours='gateway.edgerush.dev/control-plane: payments, gateway.edgerush.dev/control-plane-namespace: edge'
theirs='gateway.edgerush.dev/control-plane: blog, gateway.edgerush.dev/control-plane-namespace: blog-system'
# A data plane's identity, shaped as the control plane writes one.
identity="type: kubernetes.io/tls
stringData: { tls.crt: a, tls.key: b, ca.crt: c }"
# The data plane's Service, selecting `$1`'s pods.
selecting() {
    printf 'spec:\n  ports: [{ port: 80 }]\n  selector: { app.kubernetes.io/component: proxy, gateway.edgerush.dev/control-plane: payments, gateway.edgerush.dev/namespace: team-gateway, gateway.edgerush.dev/data-plane: %s }\n%s' \
        "$1" "${2:-}"
}
identity_secret=edgerush-proxy-web-payments-identity
for _ in $(seq 1 30); do
    if ! k "${as_control_plane[@]}" create --dry-run=server -f - \
        <<<"$(labelled Secret "$identity_secret" team-gateway 'a: b' "$identity")" >/dev/null 2>&1; then
        break
    fi
    sleep 1
done
beyond() {
    local what=$1 written=$2 out
    out=$(k "${as_control_plane[@]}" create --dry-run=server -f - <<<"$written" 2>&1) \
        && fail "$what is admitted from the control plane's ServiceAccount beyond its namespace"
    [[ $out == *"outside its own namespace, an EdgeRush control plane writes only"* ]] \
        || fail "$what is refused beyond its namespace, but not by the policy: $out"
    pass "$what is refused from the control plane's ServiceAccount beyond its namespace"
}
beyond "a different class's identity" "$(labelled Secret edgerush-proxy-web-blog-identity team-gateway "$ours" "$identity")"
beyond "an invented Service" "$(labelled Service edgerush-proxy-extra team-gateway "$ours" "$(selecting extra)")"
beyond "an ungranted load balancer" "$(labelled Service edgerush-proxy-web-payments team-gateway "$ours" "$(selecting web-payments '  type: LoadBalancer')")"
beyond "a Secret not labelled as its own" "$(labelled Secret "$identity_secret" team-gateway 'a: b' "$identity")"
beyond "a Secret labelled as another ControlPlane's" "$(labelled Secret "$identity_secret" team-gateway "$theirs" "$identity")"
beyond "a Secret labelled with its name of another namespace" \
    "$(labelled Secret "$identity_secret" team-gateway 'gateway.edgerush.dev/control-plane: payments, gateway.edgerush.dev/control-plane-namespace: blog-system' "$identity")"
# Labelled as its own, but no data plane's identity: a token Kubernetes would fill for a
# ServiceAccount of team-gateway's, and an opaque Secret.
k -n team-gateway create serviceaccount admin >/dev/null
beyond "a ServiceAccount's token Secret labelled as its own" "apiVersion: v1
kind: Secret
metadata:
  name: $identity_secret
  namespace: team-gateway
  labels: { $ours }
  annotations: { kubernetes.io/service-account.name: admin }
type: kubernetes.io/service-account-token"
beyond "an opaque Secret labelled as its own" "$(labelled Secret "$identity_secret" team-gateway "$ours" 'type: Opaque
stringData: { a: b }')"
beyond "a Secret of another name labelled as its own" "$(labelled Secret probe team-gateway "$ours" "$identity")"
# A data plane's key secret, shaped as the control plane writes one: opaque and immutable.
key_secret="type: Opaque
immutable: true
stringData: { key-secret: 0123456789abcdef0123456789abcdef }"
key_secret_secret=edgerush-proxy-web-payments-key-secret
beyond "a key secret labelled as its own that is not immutable" "$(labelled Secret "$key_secret_secret" team-gateway "$ours" 'type: Opaque
stringData: { key-secret: 0123456789abcdef0123456789abcdef }')"
beyond "a key secret labelled as its own of a certificate's type" "$(labelled Secret "$key_secret_secret" team-gateway "$ours" "$identity")"
beyond "a key secret not labelled as its own" "$(labelled Secret "$key_secret_secret" team-gateway 'a: b' "$key_secret")"
out=$(k "${as_control_plane[@]}" create --dry-run=server -f - \
    <<<"$(labelled Secret "$key_secret_secret" team-gateway "$ours" "$key_secret")" 2>&1) \
    || fail "the data plane's key secret, labelled as its own, is refused beyond its namespace: $out"
pass "the data plane's key secret, labelled as its own, is admitted beyond its namespace"
beyond "a Service not labelled as its own" "$(labelled Service edgerush-proxy-web-payments team-gateway 'a: b' "$(selecting web-payments)")"
# Labelled as its own, but selecting another workload of team-gateway's, of no selector,
# of another data plane's name, or an ExternalName.
beyond "a Service labelled as its own selecting another workload" "$(labelled Service edgerush-proxy-web-payments team-gateway "$ours" 'spec:
  ports: [{ port: 80 }]
  selector: { app: database }')"
beyond "a Service labelled as its own selecting nothing" "$(labelled Service edgerush-proxy-web-payments team-gateway "$ours" 'spec:
  ports: [{ port: 80 }]')"
beyond "a Service labelled as its own not named for the pods it selects" "$(labelled Service edgerush-proxy-other team-gateway "$ours" "$(selecting web-payments)")"
beyond "an ExternalName Service labelled as its own" "$(labelled Service edgerush-proxy-web-payments team-gateway "$ours" "$(selecting web-payments '
  type: ExternalName
  externalName: example.com')")"
out=$(k "${as_control_plane[@]}" create --dry-run=server -f - \
    <<<"$(labelled Service edgerush-proxy-web-payments team-gateway "$ours" "$(selecting web-payments)")" 2>&1) \
    || fail "the data plane's Service, labelled as its own, is refused beyond its namespace: $out"
pass "the data plane's Service, labelled as its own, is admitted beyond its namespace"
# Its own Secret, made and then written again; another's, made by its team, written over.
k "${as_control_plane[@]}" create -f - \
    <<<"$(labelled Secret "$identity_secret" team-gateway "$ours" "$identity")" >/dev/null \
    || fail "the data plane's identity Secret, labelled as its own, is refused beyond its namespace"
pass "the data plane's identity Secret, labelled as its own, is admitted beyond its namespace"
out=$(k "${as_control_plane[@]}" replace -f - \
    <<<"$(labelled Secret "$identity_secret" team-gateway "$ours" 'type: kubernetes.io/tls
stringData: { tls.crt: d, tls.key: e, ca.crt: f }')" 2>&1) \
    || fail "its own identity Secret written again is refused beyond its namespace: $out"
pass "its own identity Secret written again is admitted beyond its namespace"
k create -f - <<<"$(labelled Secret edgerush-proxy-teams-own-identity team-gateway 'a: b' "$identity")" >/dev/null
out=$(k "${as_control_plane[@]}" replace -f - \
    <<<"$(labelled Secret edgerush-proxy-teams-own-identity team-gateway "$ours" "$identity")" 2>&1) \
    && fail "another's Secret relabelled as its own is admitted from the control plane's ServiceAccount"
[[ $out == *"labelled with its ControlPlane's name and namespace"* ]] \
    || fail "another's Secret relabelled is refused, but not by the policy: $out"
pass "another's Secret relabelled as its own is refused from the control plane's ServiceAccount"
# In its own namespace, and from anyone else, nothing of it applies.
out=$(k "${as_control_plane[@]}" create --dry-run=server -f - <<<"$(labelled Secret probe edge 'a: b' 'type: Opaque
stringData: { a: b }')" 2>&1) \
    || fail "a Secret not labelled as its own is refused in the control plane's own namespace: $out"
pass "a Secret not labelled as its own is admitted in the control plane's own namespace"
out=$(k create --dry-run=server -f - <<<"$(labelled Secret probe team-gateway 'a: b' 'type: Opaque
stringData: { a: b }')" 2>&1) \
    || fail "a Secret not labelled as a control plane's is refused from the cluster's admin: $out"
pass "a Secret not labelled as a control plane's is admitted from another"
k delete namespace team-gateway --wait=false >/dev/null

# The policy on generated DataPlanes. The operator's ServiceAccount, as operator.yaml names
# it, given every right here, as the policy and not RBAC is what is judged; and one of its
# name in another namespace, which is anyone's.
k create namespace edgerush-system >/dev/null
k create serviceaccount -n edgerush-system edgerush-operator >/dev/null
k create serviceaccount -n edge edgerush-operator >/dev/null
k create clusterrolebinding edgerush-operator-planes-test --clusterrole cluster-admin \
    --serviceaccount edgerush-system:edgerush-operator \
    --serviceaccount edge:edgerush-operator >/dev/null
as_operator=(--as system:serviceaccount:edgerush-system:edgerush-operator)
as_impostor=(--as system:serviceaccount:edge:edgerush-operator)
generated() {
    printf 'apiVersion: gateway.edgerush.dev/v1alpha1\nkind: DataPlane\nmetadata: { name: web-payments, namespace: edge }\nspec:\n  controlPlaneRef: { name: payments%s }\n%s\n' "$1" "$2"
}
naming_a_gateway=$(generated '' '  gatewayRef: { name: web }')
elsewhere=$(generated ', namespace: edge-system' '  ingress: { httpPort: 80, httpsPort: 443 }')
for _ in $(seq 1 30); do
    if ! k create --dry-run=server -f - <<<"$naming_a_gateway" >/dev/null 2>&1; then
        break
    fi
    sleep 1
done
refused "a DataPlane naming a Gateway, written by hand" "is the operator's to write" "$naming_a_gateway"
refused "a DataPlane naming a ControlPlane of another namespace, written by hand" "is the operator's to write" "$elsewhere"
out=$(k "${as_impostor[@]}" create --dry-run=server -f - <<<"$naming_a_gateway" 2>&1) \
    && fail "a DataPlane naming a Gateway is admitted from a ServiceAccount of the operator's name in another namespace"
[[ $out == *"is the operator's to write"* ]] \
    || fail "a DataPlane naming a Gateway is refused from an impostor, but not by the policy: $out"
pass "a DataPlane naming a Gateway is refused from a ServiceAccount of the operator's name in another namespace"
for written in "$naming_a_gateway" "$elsewhere"; do
    out=$(k "${as_operator[@]}" create --dry-run=server -f - <<<"$written" 2>&1) \
        || fail "a generated DataPlane is refused from the operator's ServiceAccount: $out"
done
pass "a DataPlane naming a Gateway, or a ControlPlane of another namespace, is admitted from the operator's ServiceAccount"
admitted "a DataPlane naming its own namespace's ControlPlane outright" "$(generated ', namespace: edge' '  ingress: { httpPort: 80, httpsPort: 443 }')"
# Made by the operator, then changed by another.
k "${as_operator[@]}" create -f - <<<"$naming_a_gateway" >/dev/null
out=$(k patch dataplane -n edge web-payments --type merge -p '{"spec":{"replicas":{"min":5}}}' 2>&1) \
    && fail "a generated DataPlane's spec is changed by hand"
[[ $out == *"is the operator's to write"* ]] \
    || fail "a generated DataPlane's spec changed by hand is refused, but not by the policy: $out"
pass "a generated DataPlane's spec changed by hand is refused"
out=$(k patch dataplane -n edge web-payments --type merge -p '{"spec":{"controlPlaneRef":{"name":"blog"}}}' 2>&1) \
    && fail "a generated DataPlane's controlPlaneRef changed by hand is admitted"
[[ $out == *"is the operator's to write"* ]] || fail "unexpected controlPlaneRef refusal: $out"
pass "a generated DataPlane's controlPlaneRef changed by hand is refused"
out=$(k patch dataplane -n edge web-payments --type merge -p '{"spec":{"gatewayRef":null,"ingress":{"httpPort":80,"httpsPort":443}}}' 2>&1) \
    && fail "a generated DataPlane is turned into another by hand"
pass "a generated DataPlane turned into another by hand is refused"
out=$(k label dataplane -n edge web-payments team=payments 2>&1) \
    && fail "a generated DataPlane's labels changed by hand are admitted"
[[ $out == *"is the operator's to write"* ]] || fail "unexpected metadata refusal: $out"
pass "a generated DataPlane's labels changed by hand are refused"
k "${as_operator[@]}" delete dataplane -n edge web-payments >/dev/null

# The policy on a control plane's DataPlane status writes. Its roles patch the status, to
# apply Served (docs/05 §1); the operator's Accepted and Programmed are the operator's.
# DataPlanes of its own namespace, of another control plane's there, and one generated in
# team-status, a namespace of its watch scope, where its role is bound; their status the
# operator's.
k create namespace team-status >/dev/null
k create rolebinding -n team-status planes-test-payments-watched \
    --clusterrole edgerush-control-plane \
    --serviceaccount edge:edgerush-controller-payments >/dev/null
# kubectl patch reads what it patches, which the control plane, applying without reading,
# has no right to: granted here alone, as the policy and not RBAC is what is judged.
k create clusterrole edgerush-planes-test-status-reader --verb get \
    --resource dataplanes.gateway.edgerush.dev/status >/dev/null
for namespace in edge team-status; do
    k create rolebinding -n "$namespace" edgerush-planes-test-status-reader \
        --clusterrole edgerush-planes-test-status-reader \
        --serviceaccount edge:edgerush-controller-payments >/dev/null
done
operators_status='{"status":{"conditions":[
  {"type":"Accepted","status":"True","reason":"Accepted","message":"Accepted.","lastTransitionTime":"2026-11-20T00:00:00Z","observedGeneration":1},
  {"type":"Programmed","status":"True","reason":"Programmed","message":"Made.","lastTransitionTime":"2026-11-20T00:00:00Z","observedGeneration":1}]}}'
served='{"type":"Served","status":"True","reason":"Served","message":"generation 1 is what its data planes are given","lastTransitionTime":"2026-11-20T00:00:00Z","observedGeneration":1}'
k apply -f - <<<"$(data_plane ours '  ingress: { httpPort: 80, httpsPort: 443 }')" >/dev/null
k apply -f - <<<"$(printf 'apiVersion: gateway.edgerush.dev/v1alpha1\nkind: DataPlane\nmetadata: { name: theirs, namespace: edge }\nspec:\n  controlPlaneRef: { name: blog }\n  ingress: { httpPort: 80, httpsPort: 443 }\n')" >/dev/null
k "${as_operator[@]}" create -f - <<<"$(printf 'apiVersion: gateway.edgerush.dev/v1alpha1\nkind: DataPlane\nmetadata: { name: web-payments, namespace: team-status }\nspec:\n  controlPlaneRef: { name: payments, namespace: edge }\n  gatewayRef: { name: web }\n')" >/dev/null
for target in "edge ours" "edge theirs" "team-status web-payments"; do
    read -r namespace name <<<"$target"
    k "${as_operator[@]}" patch dataplane -n "$namespace" "$name" --subresource=status \
        --type merge -p "$operators_status" >/dev/null
done
# `$1` as a JSON patch of DataPlane `$3` of `$2`'s status, from the control plane's
# ServiceAccount, server-side only.
status_patch() {
    k "${as_control_plane[@]}" patch dataplane -n "$2" "$3" --subresource=status \
        --type json -p "$1" --dry-run=server 2>&1
}
add_served="[{\"op\":\"add\",\"path\":\"/status/conditions/-\",\"value\":$served}]"
for _ in $(seq 1 30); do
    if ! status_patch '[{"op":"replace","path":"/status/conditions/0/status","value":"False"}]' edge ours >/dev/null; then
        break
    fi
    sleep 1
done
out=$(status_patch "$add_served" edge ours) \
    || fail "Served on its own DataPlane is refused from the control plane's ServiceAccount: $out"
pass "Served on its own DataPlane is admitted from the control plane's ServiceAccount"
out=$(status_patch "$add_served" team-status web-payments) \
    || fail "Served on a DataPlane generated for it is refused from the control plane's ServiceAccount: $out"
pass "Served on a DataPlane generated for it is admitted from the control plane's ServiceAccount"
for change in \
    'Accepted changed|[{"op":"replace","path":"/status/conditions/0/status","value":"False"}]' \
    'Accepted made of another generation|[{"op":"replace","path":"/status/conditions/0/observedGeneration","value":2}]' \
    'Programmed taken away|[{"op":"remove","path":"/status/conditions/1"}]' \
    'a condition of another type added|[{"op":"add","path":"/status/conditions/-","value":{"type":"Other","status":"True","reason":"R","message":"","lastTransitionTime":"2026-11-20T00:00:00Z"}}]'; do
    what=${change%%|*}
    out=$(status_patch "${change#*|}" edge ours) \
        && fail "$what is admitted from the control plane's ServiceAccount"
    [[ $out == *"changes only a DataPlane's Served condition"* ]] \
        || fail "$what is refused from the control plane's ServiceAccount, but not by the policy: $out"
    pass "$what is refused from the control plane's ServiceAccount"
done
out=$(status_patch "$add_served" edge theirs) \
    && fail "Served on another control plane's DataPlane is admitted from the control plane's ServiceAccount"
[[ $out == *"only of a DataPlane naming its ControlPlane"* ]] \
    || fail "Served on another control plane's DataPlane is refused, but not by the policy: $out"
pass "Served on another control plane's DataPlane is refused from the control plane's ServiceAccount"
out=$(k "${as_operator[@]}" patch dataplane -n edge ours --subresource=status --type json \
    -p '[{"op":"replace","path":"/status/conditions/0/status","value":"False"}]' --dry-run=server 2>&1) \
    || fail "the operator's Accepted is refused from the operator: $out"
pass "the operator's Accepted is admitted from the operator"
k delete dataplane -n edge ours theirs >/dev/null
k "${as_operator[@]}" delete dataplane -n team-status web-payments >/dev/null
k delete namespace team-status --wait=false >/dev/null

# Events (docs/04 §6). Where its role is bound, a control plane's ServiceAccount creates one
# shaped as the leader writes it, and may refresh its series by a merge patch, which the
# API server takes; in its own namespace too, for policies on its Gateways; and nowhere
# else.
k create namespace team-events >/dev/null
k create rolebinding -n team-events planes-test-payments-watched     --clusterrole edgerush-control-plane     --serviceaccount edge:edgerush-controller-payments >/dev/null
k create namespace team-elsewhere >/dev/null
told='apiVersion: events.k8s.io/v1
kind: Event
metadata: { generateName: web-, namespace: team-events }
eventTime: "2026-11-26T00:00:00.000000Z"
type: Warning
reason: NotSupportedYet
action: Translate
note: "not supported yet: annotations"
regarding: { apiVersion: networking.k8s.io/v1, kind: Ingress, namespace: team-events, name: web, uid: 6f1c3c2e-0000-4000-8000-000000000001 }
reportingController: edgerush.dev/control-plane
reportingInstance: edgerush-controller-payments-0'
for _ in $(seq 1 30); do
    k "${as_control_plane[@]}" auth can-i create events.events.k8s.io -n team-events >/dev/null 2>&1 && break
    sleep 1
done
event=$(k "${as_control_plane[@]}" create -o name -f - <<<"$told" 2>&1)     || fail "an Event is refused from the control plane's ServiceAccount where its role is bound: $event"
pass "an Event is created from the control plane's ServiceAccount where its role is bound"
for namespace in team-events edge; do
    for verb in create patch; do
        k "${as_control_plane[@]}" auth can-i "$verb" events.events.k8s.io -n "$namespace" >/dev/null             || fail "the control plane's ServiceAccount may not $verb Events in $namespace"
    done
done
pass "the control plane's ServiceAccount may create and patch Events where it reads, and in its own namespace"
k "${as_control_plane[@]}" auth can-i create events.events.k8s.io -n team-elsewhere >/dev/null     && fail "the control plane's ServiceAccount may create Events where no role of it is bound"
pass "the control plane's ServiceAccount may not create Events where no role of it is bound"
# kubectl patch reads what it patches, which the control plane has no right to: patched
# here as the cluster's admin, as the API server's judgement of the series is what is
# checked.
out=$(k patch -n team-events "$event" --type merge     -p '{"series":{"count":2,"lastObservedTime":"2026-11-26T00:30:00.000000Z"}}' 2>&1)     || fail "an Event's series refreshed by a merge patch is refused: $out"
pass "an Event's series is refreshed by a merge patch"
k delete namespace team-events team-elsewhere --wait=false >/dev/null

echo "every check passed"
