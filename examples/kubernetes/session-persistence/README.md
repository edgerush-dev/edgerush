# Clients kept on their pods

An application that keeps sessions in memory needs each client to come back to the pod
that has its session. A `TrafficPolicy` on its Service does that with a cookie, whichever
Ingress or route the client comes by. [manifests.yaml](manifests.yaml) is such an
application, three pods behind an Ingress.

It takes a `ControlPlane` that watches the namespace `shop` and a `DataPlane` whose
IngressClass is `edge.web`: the two in
[In a cluster: the operator](../../../README.md#in-a-cluster-the-operator), their
`ControlPlane` watching `shop` as well. [kind/discovery.sh](../../../kind/discovery.sh)
sets both up and applies the file.

```sh
kubectl apply -f manifests.yaml
kubectl -n edge port-forward deploy/edgerush-proxy-web 8080:80 &

# The first answer names the pod and gives the cookie; with it, the same pod answers.
curl -s -c jar -b jar -H 'Host: cart.example.com' http://127.0.0.1:8080/hostname
curl -s -c jar -b jar -H 'Host: cart.example.com' http://127.0.0.1:8080/hostname

# Whether the policy applies, and any clients it cannot keep.
kubectl -n shop get trafficpolicy cart -o yaml
```

## What happens to clients

| Event | Clients with a session |
|---|---|
| The Service is scaled up | stay on their pods; only new clients go to the new ones |
| A pod is told to stop: a rollout, a scale-down | stay on it while it says it is ready, and new clients go elsewhere; then each is sent to another pod, once, and kept there |
| A pod dies | sent to another pod; requests sent to it before that is known fail |
| A pod fails its readiness probe | sent to another pod, and kept there |

A session held in memory does not move with its client. Where losing one matters, keep
sessions in a shared store, and use persistence for speed alone.

## Stopping without losing a request

By default a pod told to stop closes its port at once, and its clients' next requests
fail until the gateway hears it has gone. The Deployment's `preStop` takes three steps in
place of that:

1. **Go on serving** while clients finish: 20 seconds here. Set it to what a session needs.
2. **Say it is not ready**, by failing the readiness probe. The gateway sends its clients
   to other pods.
3. **Wait a few seconds more**, so that they have gone, and only then stop.

`terminationGracePeriodSeconds` has to be longer than all three together. An application
whose readiness fails as soon as it is told to stop skips the first step: its clients move
at once.

A rollout replaces every pod, so step 1 should also be longer than the rollout takes to
start all the new ones. A client moved before that may go to an old pod, and move again
when that one stops.
