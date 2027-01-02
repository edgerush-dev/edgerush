# EdgeRush

A Kubernetes-native API gateway written in Rust: an operator, control planes and data
planes in one binary; Ingress and Gateway API served from the same data plane; cluster-wide
rate limiting with no external store to run.

**Status: the operator runs a gateway in a cluster from two resources, and Gateway API's
conformance suite runs against it.** A `ControlPlane` and a `DataPlane` applied, or a
Gateway of a class the operator made, become a control plane that translates the cluster's
Ingresses and Gateway API objects and data planes that serve them. The proxy also serves
traffic from a YAML file, the development harness. Rate limiting runs, each pod on its own
or through EdgeRush's rate-limiting service. No images are published yet: it is built from
source. Not for production. A hobby project with no timelines.

## What it is for

- **One data plane for Ingress and Gateway API**, side by side, from ordinary Kubernetes
  objects. Ingress stays a first-class API.
- **Operator-driven.** `ControlPlane` and `DataPlane` resources become Deployments and
  Services; one control plane can drive many data planes, each its own failure domain.
- **Rate limiting per pod or across the cluster, with no external store to run.** One mode
  for each data plane: each pod limiting on what it sees, or counts kept in memory in
  EdgeRush's own rate-limiting service, packaged with it. Limits keep working when the
  control plane is down.
- **Low added latency, measured.** Thread-per-core on Tokio, our own HTTP/1 server and
  client, compiled filter chains. `bench/` compares EdgeRush with NGINX, HAProxy, Envoy and
  Kong doing the same work on the same machine.

## What works today

### The data plane

Its config is read from a file every second, or taken from a control plane's stream; a
change takes over without dropping a request.

- **Protocols:** HTTP/1.1, HTTP/2 and HTTP/3 (QUIC, on quiche) from clients; HTTP/1.1 and
  HTTP/2 to backends; gRPC, and grpc-web bridged to it; WebSocket over all three client
  protocols; TCP, UDP, and TLS passthrough routed by SNI.
- **TLS** on BoringSSL: certificates chosen by SNI and rotated by replacing their files;
  mTLS towards clients and towards backends.
- **Routing** with Gateway API's matches and precedence (host, path, method, headers,
  query); header changes and rewrites, a rule's or a backend's own, redirects and mirrors;
  CORS, a browser's preflights answered by the gateway; answers compressed in zstd or gzip
  where a rule asks; weighted backends.
- **Authentication**, a rule at a time: JSON Web Tokens, API keys, users by basic
  authentication, the name in a verified client certificate, and an external authorization
  service, asked over HTTP or by Envoy's `ext_authz` over gRPC.
- **Clients allowed or denied by address**, a rule or a TCP, TLS or UDP route at a time.
- **Upstreams:** pooled connections; power-of-two-choices or round-robin, with slow start,
  or consistent hashing; a client kept on one endpoint by a cookie; HTTP, gRPC and TCP
  health checks; endpoints that cannot be connected to set aside; timeouts for the request
  and for each try; retries on HTTP and gRPC statuses, within a budget; a cap on the
  requests in flight to each backend pod, with a bounded queue.
- **At the edge:** `X-Forwarded-*` and `Via`, believed only from listed proxies; PROXY
  protocol v1 and v2; request IDs; W3C trace context, with sampled requests' spans sent to
  an OpenTelemetry collector; caps on connections and a fair share of each worker for every
  upstream; a drain on SIGTERM; Prometheus metrics; access logs, a line of JSON for each
  request, WebSocket and passthrough connection, to stdout or a file reopened on SIGUSR1.
- **Rate limiting:** limits on route rules, keyed by the client's address, by who
  authentication says it is (or, experimentally, by a request header), or by nothing, one
  count for all; each a token bucket, a fixed window or an exact
  rolling window, and dry runs that count without refusing. A
  refusal is a 429 with `Retry-After` and the `RateLimit` field. A data plane runs one
  mode, `off` (limits checked, none enforced) unless it says otherwise:
  - `local`: each proxy process limits on what it sees, with no service to run.
  - `synchronous`: the key's owner in the rate-limiting service
    (`edgerush-ratelimit-service`, its pods serving both modes and forming a cluster store,
    optionally over mutual TLS) decides every request, its key hashed under a secret every
    data plane shares (`service.key_secret`). A request waits for its owner at most a stated
    time, and what happens while an owner is out of reach is stated too: allow, deny, or
    the data plane's own buckets until it answers. Each key's owner copies it to the key's
    replicas, so a pod's keys carry on when it leaves.
  - `asynchronous`: each process decides every request from its own copy of each key,
    waiting on no one, and shares what it admitted with each key's owner in the service's
    cluster store every cycle, through one of the key's replicas while the owner is out of
    reach; a burst on a key it has not heard of yet may overshoot a little. Its limits are
    token buckets.

### In Kubernetes

- **`edgerush operator`**, which turns each `ControlPlane` into a control plane's
  Deployment, the Service its data planes dial and its GatewayClass, and each `DataPlane`
  naming it into a data plane's Deployment, autoscaler and disruption budget, its
  IngressClass and its Gateway. The control plane is its planes' certificate authority and
  writes each data plane's Service. One control plane serves several data planes, each
  translated on its own. A Gateway written alone, of a class a `ControlPlane` made, gets a
  `DataPlane` of its own (Gateway-first), within what the class's `PlatformDefaults` allow.
  A `ControlPlane` that declares its rate-limiting service (`rateLimiting.service`) has it
  deployed and formed, and its `DataPlane`s of either shared mode count through it.
- **`edgerush controller`**, the control plane for its data planes: one from a settings
  file, or every `DataPlane` that names its `ControlPlane`, each translated on its own. It follows
  IngressClasses, Ingresses, Services and Secrets and translates them each time they
  change: Ingresses' rules and default backends, paths of every type, Services' ports
  spoken to as their `appProtocol` says, TLS from Secrets, and plain HTTP redirected to
  HTTPS for the hosts an Ingress secures. Where the Gateway API's CRDs are installed, it
  serves its data plane's Gateway beside them, from one data plane: the Gateway's
  listeners and the ListenerSets it takes, HTTPRoutes, GRPCRoutes, TLSRoutes, TCPRoutes
  and UDPRoutes, ReferenceGrants, and BackendTLSPolicies, their CA certificates from
  ConfigMaps or the system's. It streams each config to its data planes over gRPC and
  mutual TLS, writes the status of each Ingress and Gateway API object (replicas elect one
  writer by a Lease; a Gateway is `Programmed` once its data plane's pods run it), and
  serves an admission webhook that refuses an Ingress or a policy it could not serve.
- **Policies**, resources of EdgeRush's own that attach to Gateway API objects, Ingresses
  or Services:
  - `RateLimitPolicy`: limits on a Gateway, a listener, a route, one of its rules or an
    Ingress;
  - `AuthPolicy`: the authentication above, on a Gateway, a route, a rule or an Ingress;
  - `RoutePolicy`: compression;
  - `AccessPolicy`: the clients allowed and denied by address, on a Gateway, a listener, a
    route of any kind, a rule or an Ingress;
  - `TrafficPolicy`: a Service's session persistence, consistent hashing, slow start of new
    pods, health checks of each pod, or cap on its requests in flight, with a queue where one
    is asked for; and a PROXY protocol header to its pods behind TCP and TLS routes.
- **`Filter`**, which a rule of an HTTPRoute or a GRPCRoute names, as an `ExtensionRef`, for
  what Gateway API has no filter for: the grpc-web bridge, and CORS for a GRPCRoute. An
  Ingress names them in an annotation, `gateway.edgerush.dev/filters: "grpc-web, app-origin"`.
- **`edgerush proxy --control-plane`**, a data plane taking its config from that stream.
  Nothing is served until the first config runs; with the control plane gone, it serves
  on, and dials again.
- **Endpoints**, followed by the data plane itself so that they keep changing with the
  control plane down:
  - from a Service's EndpointSlices, which the data plane lists and watches;
  - from a DNS name, `dns: "web.shop.svc.cluster.local:8080"`, looked up again as each
    answer's time to live runs out; an Ingress annotated
    `gateway.edgerush.dev/service-upstream: "true"` reaches its backends this way, by the
    Service's own address, as a mesh may want;
  - preferring the endpoints EndpointSlices hint for the data plane's zone, for a Service
    that asks for hints (`trafficDistribution`). Spread the data plane's pods evenly over
    the zones: a zone's backends take what that zone's data planes receive.
- **Default-deny egress:** an address discovered or resolved is never sent to if it is
  unspecified, loopback, link-local, multicast, a cloud's metadata service, the pod's own,
  the API server's, or one of the gateway's own pods or their Services' addresses, which
  the control plane names (`--own-name`); an IPv4 address carried in IPv6 is read as the
  IPv4 it is.
- **Gateway API conformance:** the upstream suite runs in kind (`kind/conformance.sh`), and
  every night on GitHub. GATEWAY-HTTP, GATEWAY-GRPC, GATEWAY-TLS, GATEWAY-TCP and
  GATEWAY-UDP pass their core tests, and the extended features that pass are listed in each
  GatewayClass's `supportedFeatures`: only those are claimed.
- Tested end to end in kind: the operator (`kind/operator.sh`), each route kind and the
  control plane gone and back (`kind/stream.sh`), backends scaled and rolled out under
  load (`kind/discovery.sh`), counts shared across data-plane pods through the
  rate-limiting service (`kind/ratelimit.sh`), and that service under faults
  (`kind/chaos.sh`).

**Not yet:** published images; IP allow and deny lists; body-size limits; limits
driven by external data.

## Trying it

### A data plane from a file

With a backend on port 9000, save this as `edgerush.yaml`:

```yaml
listeners:
  web:
    address: "127.0.0.1:8080"
    protocol: http
    proxy_protocol: off
    forwarding: { trusted_proxies: [], trusted_only_headers: [Forwarded, X-Real-IP, "X-Forwarded-*"] }
    request_id: generate
routes:
  - name: hello
    listeners: [web]
    hostnames:
      - { name: "*", falls_through: false }
    rules:
      - matches:
          - path: { prefix: / }
        forward:
          backends:
            - { upstream: app, weight: 1 }
upstreams:
  app: { load_balancer: p2c, endpoints: { listed: ["127.0.0.1:9000"] } }
```

```sh
cargo build --release -p edgerush
python3 -m http.server 9000 --bind 127.0.0.1 &   # a backend, if you have none
./target/release/edgerush proxy --config edgerush.yaml
curl -i http://127.0.0.1:8080/
```

A worker runs on every CPU, sharing each port between them; Windows cannot, so there add
`--workers 1`. `edgerush proxy --help` lists the options.

The format asks for choices such as `forwarding` and `proxy_protocol` to be stated rather
than defaulted, as the control plane states them. More to start from:

- [Docker Compose](examples/docker-compose/README.md): a complete local demo with backends.
- [Examples](examples/README.md): runnable HTTP and gRPC configs, with routing tests and
  `explain` commands.
- [all-features.yaml](examples/all-features.yaml): every implemented feature, once.
- [schema/config.schema.json](schema/config.schema.json): every field of the config,
  made from the code; editors use it for completion and checks.
- `bench/proxy.yaml` and `fuzz/seeds/config/`: fuller configs, with TLS, HTTP/3,
  passthrough and more.

### Checking a config: `explain` and `test`

`edgerush explain` says where a request to a listener would go, and why no other match took
it, from the same file and without running anything:

```sh
./target/release/edgerush explain --config edgerush.yaml --listener web --client 203.0.113.7 --protocol 1.1 --method GET --url http://localhost/
```

`edgerush test --config edgerush.yaml tests.yaml` checks a file of such requests: where
each is expected to go and, given what its upstream answers, what its client gets. It exits
1 when one goes elsewhere or is answered otherwise, so a config's tests can run in CI.

### In a cluster: the operator

`kind/operator.sh 1.37` builds the binary into an image, `edgerush:dev`, makes a kind
cluster, installs the operator from `crates/planes/install/` (the CRDs, roles, admission
policies and the operator's Deployment) and checks what it makes. Install the matching
`admission.yaml` and `roles.yaml` before `operator.yaml`. The operator withdraws RBAC grants
if a required admission policy or its Deny binding is missing or changed. The prefixes
`edgerush-controller-` and `edgerush-proxy-` on Roles and RoleBindings are reserved for it.
With the operator
installed, two resources make a gateway, serving the Ingresses of class `edge.web` and
Gateway `web`'s routes. A ControlPlane follows its own namespace unless its `watch` says
otherwise, so these are in `edge`:

```yaml
apiVersion: gateway.edgerush.dev/v1alpha1
kind: ControlPlane
metadata: { name: edge, namespace: edge }
spec: {}
---
apiVersion: gateway.edgerush.dev/v1alpha1
kind: DataPlane
metadata: { name: web, namespace: edge }
spec:
  controlPlaneRef: { name: edge }
  gateway:
    listeners: [{ name: http, port: 8080, protocol: HTTP }]
  ingress: { httpPort: 80, httpsPort: 443 }
```

The admission webhook is on by default, registered once the control plane has published
its authority's bundle; `webhook: { enabled: false }` turns it off.

### In a cluster: `controller`

The operator runs the control plane and the data plane as below; they can also be run by
hand.

```sh
edgerush controller --data-plane data-plane.yaml
```

run in a cluster, follows the IngressClasses, Ingresses, Services and Secrets there and
translates them for that data plane each time they change, once all have been listed (with
`--control-plane`, for every `DataPlane` naming it, each on its own). Each
translation is reported on stderr, a line for each finding: each object left out, and why,
a RateLimitPolicy refused among them; each path whose backend is not there; what of an
Ingress's `tls` is not served as it lists it; and each path another Ingress already has.

`data-plane.yaml` holds the data plane's settings, which a `DataPlane` resource states in a
cluster:

```yaml
ingress_class: edge
cluster_domain: cluster.local
ingress_hosts_fall_through: false
ingress_https_redirect: true
ingress_https_redirect_max_age: 30
```

| Setting | What it is |
|---|---|
| `id` | Optional: the SPIFFE ID the data plane's certificate carries, `spiffe://<trust domain>/<path>`. The config stream serves only the data plane whose certificate carries it, refusing any other with why; left out, any data plane the stream's authorities signed is served. A `DataPlane`'s is its own, written into its certificate. |
| `ingress_class` | The IngressClass whose Ingresses this data plane serves. |
| `cluster_domain` | The cluster's DNS domain, which Services' names end in. |
| `ingress_hosts_fall_through` | Whether an Ingress host stays a candidate on hosts a more specific one also covers; `false` is ingress-nginx's way. |
| `ingress_https_redirect` | Whether plain HTTP to a host an Ingress's `tls` lists is redirected to HTTPS, as a `DataPlane` does by default. An Ingress's `gateway.edgerush.dev/https-redirect: "false"` or `"true"` overrides it for its own routes. |
| `ingress_https_redirect_max_age` | How long, in seconds, a client may keep that redirect (30 for a `DataPlane` by default). |
| `gateway` | Optional: the Gateway this data plane is, as `namespace/name`. Its listeners are bound: one data-plane listener for each port they state, named `port-<n>`, and one more, `port-<n>-udp`, for a port's UDP listener. Ingress binds only its own two ports, below, and only while it serves something there. |
| `ingress_http_port` | Optional: the port an Ingress is served on over plain HTTP, 80 by default: shared with the Gateway's listener there if that is `HTTP`, bound for `http` if no listener of the Gateway is. |
| `ingress_https_port` | Optional: the port the hosts an Ingress's `tls` lists are served on over HTTPS, 443 by default: shared with the Gateway's listener there if that is `HTTPS`, bound for `https` if no listener of the Gateway is, and named in a redirect there unless 443. |
| `ports` | Optional: each port's settings, as a config's listener states them: `http3` (an `https` port's alone), `proxy_protocol`, `forwarding`, `request_id`, `access_log`, and `session_idle_seconds` and `session_answers` (for its UDP listener alone, which of the others takes `access_log` only). A port not listed trusts no proxy's forwarding headers, gives each request an ID and logs nothing. |
| `ip_family` | Optional: `ipv4`, the default, binds `0.0.0.0`; `ipv6` and `dual` bind `[::]`. |
| `backend_authorities` | Optional: certificates in PEM trusted for a Service port spoken to over TLS (`appProtocol: kubernetes.io/wss`). |
| `rate_limiting` | Optional: its `mode`, `off` or `local`, its `max_key_bytes`, and its `global` limits, each written as in a limits file. |
| `tracing` | Optional: where the spans of sampled requests go and which are sampled: `collector` (a Service: `kind`, `name`, `namespace`, `port`, and `from`, the namespace a ReferenceGrant must let reach it), `service_name`, `sampling_rate` and `parents`, the last three as a config states them. |
| `data_plane` | Optional: the data plane's own settings, as a config states them, written into every config. `own_service: edgerush.edge.svc.cluster.local` names the Service of the data plane's own pods, whose EndpointSlices say its zone. |

The rest is chosen by flags:

| Flags | What they do |
|---|---|
| `--control-plane edge` | Instead of `--data-plane`: serve every `DataPlane` naming this ControlPlane, as the operator runs it. |
| `--namespace shop`, once for each | Follow these namespaces alone, not the whole cluster. |
| `--namespace-selector 'team=payments'` | Instead, follow the namespaces whose labels the selector matches, as they come to match and stop: each that comes to match is taken in once all of it has been listed. |
| `--write-config config.yaml` | Write each config as a file `edgerush proxy --config` reads, without the certificates it names. |
| `--listen [::]:9443 --certificate tls.crt --key tls.key --authorities ca.crt` | Serve the config stream, gRPC over mutual TLS: each config goes to the data plane that dials with a certificate those authorities signed carrying the settings' `id`, or to any they signed where the settings state none, and what each says of it is reported; another is refused, with why. |
| `--leader-lease edge/edgerush-control` | Replicas elect the one that writes status by this Lease. Each needs its Pod's name as `HOSTNAME` and its UID as `EDGERUSH_POD_UID` (the downward API's `metadata.uid`), or does not start. |
| `--webhook-listen [::]:8443 --webhook-certificate tls.crt --webhook-key tls.key` | Serve the admission webhook, HTTPS, reviews `POST`ed to `/validate`: an Ingress of the class that would not translate alone is refused, with why. |
| `--health [::]:8081` | Answer a readiness probe, plain HTTP at `/ready`. |
| `--metrics [::]:9090` | Serve the controller's own metrics, plain HTTP at `/metrics`: when each certificate handed to the data plane expires, `edgerush_certificate_expiry_timestamp_seconds`. Every replica serves them. |

`edgerush controller --help` has the rest.

A data plane dials the stream with
`edgerush proxy --control-plane edgerush-control.edge.svc:9443 --certificate tls.crt --key tls.key --authorities ca.crt`.
`kind/stream.sh` sets the whole thing up in a kind cluster through the operator, from a
`ControlPlane` and a `DataPlane`, which are a working example.

## Building

The Rust toolchain is pinned in `rust-toolchain.toml`; `rustup` installs it on first use.

TLS is BoringSSL, built from source by `boring-sys`, which needs cmake and libclang
(`apt install cmake libclang-dev` on Ubuntu) and on Windows NASM as well. On Windows,
which works for development but is not a recommended path, point `LIBCLANG_PATH` at the
directory holding `libclang.dll` and `ASM_NASM` at `nasm.exe`, for instance in the `[env]`
table of `~/.cargo/config.toml`. Go is not needed. A first build of BoringSSL takes a few
minutes.

```sh
./check.sh
```

runs every check, stopping at the first that fails; all must pass before every commit. One
of them, the dependencies' advisories and licences (`deny.toml`), needs `cargo-deny`
(`cargo install --locked cargo-deny@0.20.2`, the version CI uses) and the network, to read
the RustSec advisory database. The tests are run by `cargo-nextest`
(`cargo install --locked cargo-nextest@0.9.152`, or its prebuilt binary, the version CI
uses). Another, the tests of the benchmark scripts in `bench/`,
needs `python3`, its standard library alone. The first run of `check.sh` builds BoringSSL
a second time, for vendored quiche's own tests, which have a lock file and a target
directory (`target/vendored`) of their own. CI (`.github/workflows/ci.yml`) runs
`check.sh` itself, on Linux, for every push to `main` and every pull request.

## Benchmarks

Micro benchmarks count instructions under valgrind (`iai-callgrind`), so results do not
depend on how busy the machine is. They need Linux; WSL2 is enough. They run on the
binaries' allocator, mimalloc, except the rule evaluation benchmark, whose DHAT counts only
what the C library's `malloc` hands out. A benchmark whose measured code allocates takes its
input through `edgerush_bench_support::warmed`, so that it counts what a thread already
serving pays rather than mimalloc fetching its first page of a size.

```sh
cargo install iai-callgrind-runner --version 0.16.1   # must match Cargo.toml exactly
cargo bench -p edgerush-router
```

Valgrind must be recent: 3.18 (Ubuntu 22.04) runs but reports zero instructions for
current Rust; 3.27 works. Each run is compared with the previous one kept in `target/iai`.
From a checkout on a Windows drive, point `CARGO_TARGET_DIR` at the Linux filesystem.

The macro benchmark, the proxy under load beside NGINX, HAProxy, Envoy and Kong, is in
`bench/` ([bench/README.md](bench/README.md)).

## Fuzzing

Code that reads untrusted input has a fuzz target in `fuzz/`, a package of its own outside
the workspace. Fuzzing needs a nightly compiler (for the instrumentation only; EdgeRush
itself builds on the pinned stable toolchain) and Linux; WSL2 is enough.

```sh
rustup toolchain install nightly --profile minimal
cargo install cargo-fuzz
cargo +nightly fuzz list
mkdir -p fuzz/corpus/normalise
cargo +nightly fuzz run normalise fuzz/corpus/normalise fuzz/seeds/normalise -- -max_total_time=600
```

The first directory is the corpus the fuzzer grows (not kept in git); `fuzz/seeds/` holds a
few hand-written inputs per target that show it the input format.

Many targets compare the real code with the slow reference implementations in the router's,
the filters' and `edgerush-ext-authz`'s `reference` modules, the same ones the property tests
use. Among the others (each target's file says what it holds to):

| Target | What it holds to |
|---|---|
| `request_host` | Agrees with the `http` crate's reading of a host. |
| `quic_header` | Agrees with quiche's parser. |
| `config` | Reading and compiling a config file never fail, and what compiles is whole. |
| `config_stream` | Any bytes read as the messages either end of the config stream sends never fail; a config given to run is the latest sent, with every certificate and the limits it names at the versions it names, and each refusal is told. |
| `test_file` | Reading, checking and running a file of `edgerush test`'s tests never fail. |
| `service_file` | Reading and checking the rate-limiting service pod's config file never fail, and the pod runs what the file says, on a store the store would take. |
| `rules_compile` | A limit rule's three parts compile or fail with an error placed in the part it is about, and what compiles decides a request without failing. |
| `admission_review` | Any bytes read as a webhook review never fail, and the answer carries the review's uid. |
| `snapshot` | Any bytes read as a controller replica's snapshot never fail, and a snapshot read is written and read back the same. |
| `dns_answer` | Any bytes read as a nameserver's answer never fail, and each address found is listed once, in order. |
| `cluster_wire` | Any bytes read as a message between the rate-limiting service's pods, on either stream, never fail, and what is taken comes back the same; any run of pieces is put together without failing or holding past its bound. |
| `jwt_token` | Whatever a client sends as its `Authorization` field, checking it never fails and says the same twice; nothing passes whose signature was not looked at and found good, and nothing after the signature is said of one that was not. |
| `jwt_key_set` | Reading any key set never fails; a set taken has a key that can check a token and no private material, each key published is taken or set aside once, and BoringSSL is given what it takes. |

An input that fails is saved under `fuzz/artifacts/`: fix the bug and add the input to the
unit tests. Run a target after changing the code it covers. Being
outside the workspace, the package is formatted on its own:
`cargo fmt --manifest-path fuzz/Cargo.toml`; `check.sh` fails if it is not.

## Layout

```
crates/edgerush    the binary, one subcommand for each part: `edgerush operator`, which
                   makes what runs each ControlPlane and DataPlane, `edgerush proxy`, a data plane, its config from a file for development
                   (`--config file.yaml`) or from a control plane (`--control-plane`),
                   `edgerush controller`, a control plane for its data planes, `edgerush explain`,
                   where a request would go and why, and `edgerush test`
crates/allocator   what the binaries ask of their allocator, mimalloc, beyond allocating
                   (`edgerush-allocator`): a thread that has it hand back, once a second, what a
                   quiet process freed
crates/bench-support
                   what the micro benchmarks share (`edgerush-bench-support`): the allocator left
                   as a serving thread has it before what is measured; benchmarks only
crates/certificates
                   a certificate and its key read and checked to belong together
                   (`edgerush-certificates`), by BoringSSL: what the data plane presents and what
                   translation admits are read by the same code; no I/O
crates/cluster     the rate-limiting service's cluster store (`edgerush-cluster`): an elected
                   table of shard owners, leases, copies to replicas and handoffs, for any value
                   that merges; pure, no I/O; both of the service's modes run on it
crates/cluster-asynchronous
                   the asynchronous mode on the cluster store (`edgerush-cluster-asynchronous`):
                   the owner's state of a key as the store's value, merged by the larger of
                   each part, the mode's applying of data planes' batches and answering them
                   over any store holding its values, and the data planes' routing by the
                   table; pure, no I/O; the service's pod and the proxy run it
crates/cluster-modes
                   the rate-limiting service's pod, both modes over one cluster store
                   (`edgerush-cluster-modes`): each key holding either mode's value, the mode
                   its key's top bit says, the store counting each kind's keys apart, and each
                   mode's logic beside the other's; pure, no I/O; each mode's tests on it, and
                   the benchmarks of its batches and ticks
crates/cluster-sim the cluster's simulation (`edgerush-cluster-sim`): the store's pods over a
                   network that delays, loses and cuts, each pod both modes', with clients
                   standing for data planes of either mode or of both, seeded and deterministic; its scenarios and chaos runs are its tests, and
                   `cargo run --release -p edgerush-cluster-sim --bin measure` sweeps them; the
                   rate-limit workloads (bursts, skew, data planes of many workers, a second
                   limit, TCP loss, restarts) measured against the contract, with
                   `--bin workloads` printing their tables
crates/cluster-synchronous
                   the synchronous mode on the cluster store (`edgerush-cluster-synchronous`):
                   each request decided by its key's owner, give-backs and requests under
                   several keys, over any store holding its values; pure, no I/O; the
                   service's pod runs it
crates/config      the config model and its compilation (`edgerush-config`): pure, format-free
crates/control-service
                   the config stream over gRPC and mutual TLS (`edgerush-control-service`):
                   the control plane's server and the data plane's client, TLS 1.3 alone and
                   each end checked against the stream's own authorities
crates/control-stream
                   the config stream between control plane and data planes
                   (`edgerush-control-stream`): pure, no I/O; its messages, what a control plane
                   sends each data plane, and how a data plane holds a config until it has its
                   certificates, then runs the two whole
crates/controller  the control plane (`edgerush-controller`): the objects a data plane's config is
                   made of, followed, translated once every kind is listed and again on each
                   change, a moment's changes at once, and each config that compiles handed on
crates/crdgen      Rust types written from a CRD's schema (`edgerush-crdgen`), adapted from
                   kopium (its NOTICE): an enumerated string kept a `String`, a missing field
                   read empty, so that no object of a newer release fails its list, and the
                   schema's defaults filled in, as the API server fills them; no I/O
crates/discovery   a Kubernetes Service's endpoints, from its EndpointSlices (`edgerush-discovery`):
                   which addresses take requests, and which are hinted for a zone; pure, no I/O
crates/dns         DNS's wire (`edgerush-dns`): A and AAAA queries written and a nameserver's
                   answers read, for upstreams that resolve a name; pure, no I/O
crates/egress      default-deny egress (`edgerush-egress`): the addresses the gateway never sends
                   to, of those it discovers or resolves; pure, no I/O
crates/explain     where a request would go and why (`edgerush-explain`): what `edgerush explain`
                   prints and `edgerush test` checks, worked out by the request core without a
                   data plane; no I/O
crates/ext-authz   Envoy's external authorization protocol over gRPC (`edgerush-ext-authz`):
                   the check a data plane sends a service, written, and the service's answer
                   read into what the data plane does with it; pure, no I/O
crates/filters     built-in filters (`edgerush-filters`): pure, on plain `http` types
crates/gateway-api the Gateway API kinds EdgeRush follows (`edgerush-gateway-api`), their types
                   written by `edgerush-crdgen` from the CRDs in its `crds/`, fetched from a
                   release by its `fetch.sh`; a test fails when the two differ; no I/O
crates/jwt         JSON Web Tokens (`edgerush-jwt`): a request's bearer token read and checked
                   against the issuers its rule trusts, and an issuer's key set read; pure, no
                   I/O and no cryptography of its own: the proxy checks signatures over BoringSSL
crates/key-fetch   an issuer's key set fetched from its URL (`edgerush-key-fetch`), held to the
                   egress rules; the control plane's leader runs it, a data plane never does
crates/kubernetes  EdgeRush's client of the Kubernetes API (`edgerush-kubernetes`): it lists and
                   watches the kinds EdgeRush reads and does nothing else, over h2 and BoringSSL
crates/memory      what data takes in memory (`edgerush-memory`), worked out from its types'
                   sizes, for counts that follow real memory; pure, no I/O
crates/operator    the operator (`edgerush-operator`): ControlPlanes and DataPlanes turned into
                   what runs them, and kept so
crates/otlp        OpenTelemetry's trace export over gRPC (`edgerush-otlp`): a sampled request's
                   spans written as the bytes a collector is sent, and its answer read; pure, no
                   I/O
crates/planes      EdgeRush's own kinds (`edgerush-planes`), ControlPlane, DataPlane,
                   PlatformDefaults, the policies and Filter: the CRDs,
                   ClusterRoles and admission policy the install ships in its `install/`, the
                   types written from the CRDs by `edgerush-crdgen`, and the objects the
                   operator makes for each resource, a pure function; no I/O
crates/protection  backend protection (`edgerush-protection`): each backend pod's requests in
                   flight, counted by a data plane's workers together, and the queue for a full
                   backend; no I/O
crates/ratelimit   rate limiting (`edgerush-ratelimit`): pure, no I/O; the admission models as
                   reference implementations behind one interface, an example that runs the same
                   clients through each (`cargo run -p edgerush-ratelimit --example timelines`),
                   local mode's limiter, and the asynchronous mode's protocol: the data plane's
                   participant and the owner's applying of a report
crates/ratelimit-service
                   the rate-limiting service (`edgerush-ratelimit-service`): the cluster store's
                   pods, each serving both modes, over gRPC, the data planes' streams to them,
                   and the `edgerush-ratelimit-service` binary
crates/proxy       the data plane (`edgerush-proxy`): listeners, TLS, our HTTP/1 server and client,
                   HTTP/2 on h2, HTTP/3 on quiche, upstream pools and the request core between them,
                   and each rate-limiting mode's side of the data plane
crates/router      request matching (`edgerush-router`): pure logic, no I/O
crates/rules       limit rules (`edgerush-rules`), a spike of the DSL question: expressions over the
                   request context in CEL's syntax for the part rules need, and rules as plain
                   fields, checked when compiled and decided without allocating; pure, no I/O
crates/tap         watching requests (`edgerush-tap`): what a tap asks for, what of a request it is
                   shown and what is hidden, and how it is written; pure, no I/O
crates/telemetry   metrics and access logs (`edgerush-telemetry`): counters sharded by thread, the
                   Prometheus text format, an access-log record as a line of JSON
crates/translate   translation (`edgerush-translate`): Kubernetes objects into the config one data
                   plane runs, what the control plane does on every change; pure, no I/O
bench              the macro benchmark: load generator, proxy and backend on one Linux machine
                   (bench/README.md)
fuzz               fuzz targets (cargo-fuzz; not part of the workspace)
interop            EdgeRush as a quic-interop-runner endpoint (interop/README.md)
vendor/quiche      quiche 0.30.1 with changes of ours, built in place of the published crate
                   (vendor/quiche/VENDORED.md; BSD-2-Clause, not part of the workspace)
vendor/h2          h2 0.4.20 with changes of ours, built in place of the published crate
                   (vendor/h2/VENDORED.md; MIT, not part of the workspace)
```

Crates are internal to this workspace and are not published.

## Contributing

Contributions are welcome, AI-assisted ones included: [CONTRIBUTING.md](CONTRIBUTING.md)
says how. Security problems are reported privately ([SECURITY.md](SECURITY.md)), and
everyone taking part follows the [code of conduct](CODE_OF_CONDUCT.md).

## License

Apache-2.0 — see [LICENSE](LICENSE). `vendor/quiche` is quiche's, under its own BSD 2-Clause
licence ([vendor/quiche/COPYING](vendor/quiche/COPYING)), and `vendor/h2` is h2's, under its
own MIT licence ([vendor/h2/LICENSE](vendor/h2/LICENSE)). `crates/crdgen` is adapted from
kopium, under the same Apache-2.0 ([crates/crdgen/NOTICE](crates/crdgen/NOTICE)), and
`crates/gateway-api/crds` holds the Gateway API's CRDs as its releases publish them, under
the same Apache-2.0, copyright the Kubernetes Authors.
