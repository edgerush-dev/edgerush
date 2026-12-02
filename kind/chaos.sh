#!/usr/bin/env bash
# The rate-limiting service under faults, end to end in a kind cluster (docs/06 §4, 10 §1):
# kind/ratelimit.sh's cluster, service and load (kind/ratelimit-setup.sh), a fault struck
# while both DataPlanes take load over one limit and within another, and what each admitted
# and refused, and how long the service took to heal, written down, a line a run; and each
# run held to kind's envelope (kind/chaos-envelope.tsv, measured from such lines) and the
# margins below, every run made before it fails. On the laptop alone, on demand: a long run.
#
#   kind/chaos.sh 1.37                       every fault three times, then delete the cluster
#   RUNS=10 kind/chaos.sh 1.37 F1 F7         F1 ten times, then F7 ten times
#   RESULTS=f1.tsv KEEP=1 kind/chaos.sh 1.37 F1
#
# The faults. "The key" is the Synchronous DataPlane's over the limit, "its owner" the
# service pod owning it:
#   F0          none, to measure the others against
#   F1          the key's owner killed (SIGKILL), its container restarted in its pod
#   F2          a follower killed: a service pod owning none of the run's four keys, or
#               failing that, not the key
#   F3          the key's owner deleted, a new pod in its place
#   F4          a pod of each DataPlane killed
#   F5          a pod of each DataPlane cut off from the owner of its DataPlane's key
#   F6          a pod of each DataPlane cut off from every service pod
#   F7          the key's owner cut off from the other service pods and the data planes
#   F8-stopped  the control plane down: the operator scaled to nought first (it puts back a
#               controller scaled to nought), then the controller
#   F8-hung     the control plane down: every controller pod paused (SIGSTOP), connections
#               open and nothing answering; it has no liveness probe, so it stays so
#   F9-stopped  as F8-stopped, the key's owner deleted while the control plane is down
#   F9-hung     as F8-hung, the same
#   F10-short   the key's owner paused 300 ms, under the leader's bound of some 380 ms
#   F10-long    the key's owner paused 5 s
#
# A run, its time counted from the window's start: the four loads (the counted limit, a
# bucket of 20 a second and a burst of 20, at about three times its rate; another limit of
# the same at some nine tenths of its rate, two clients a request every 100 ms each; on each
# DataPlane) start one at a time before it, the service pods scraped between, so that the
# pod whose keys owned rise owns that load's key (no metric names a key's owner); started
# early, the counted keys have spent their bursts by the window. The window is 30 s, the
# fault at 10 s; cuts and long pauses end at 20 s; the control plane is down from 5 s to
# 30 s (F8), or to 25 s with the owner deleted at 10 s (F9). Only answers to requests sent
# within the window are counted. Then, the fault over: the time until healed (three service
# pods Ready, each serving one table, the same, unchanged for 3 s; the control plane and
# both DataPlanes' pods Ready and answering), and 10 s over a limit of its own on each
# DataPlane, admitted, to show each limiting as one again. Pods a run killed are replaced
# after it, so that each kill strikes a container never restarted. Each run's three limits are its
# own, from 20 kept for it in turn (a DataPlane takes at most 64): a key, quiet, is forgotten
# within seconds, so one met again 20 runs on is new.
#
# Kills and pauses are signals to the pod's process, from the kind node (crictl gives its
# pid); cuts, iptables drops in the service pods' network namespaces, from the node, as
# bench/ratelimit makes them: a black hole, open connections included. A cut is made on the
# service pods' side, where a data plane's packets arrive from its own address whether it
# dialled a pod or the service's ClusterIP.
#
# Results go to $RESULTS (target/kind/chaos-<time>.tsv by default), tab-separated, a header
# then a line a run: the run, the fault, the pods struck, the owners of the four keys (so:
# sync over, sw: sync within, ao and aw: async's; ? where none was told apart), each load's
# answers in the window by status (200, 429 and any other, 000 for none), the seconds to
# heal, the naming's generation after, what each DataPlane admitted after, and what of the
# run lay outside the envelope ("-" for nothing).
#
# The gate: each count may lie outside its fault's envelope by 5% of what the window's
# limit takes (Lucas): admitted over the limit, either way, and unanswered there, by 30 of
# 600; refused or unanswered within the other limit by 24, of the some 480 its load sends;
# admitted after, either way, by 11 of 220; and the time to heal may be half again its most.

set -euo pipefail

cd "$(dirname "$0")/.."
. kind/ratelimit-setup.sh

version="${1:?usage: kind/chaos.sh <Kubernetes version> [fault...]}"
shift
ALL="F0 F1 F2 F3 F4 F5 F6 F7 F8-stopped F8-hung F9-stopped F9-hung F10-short F10-long"
faults="${*:-$ALL}"
for fault in $faults; do
    case " $ALL " in *" $fault "*) ;; *) echo "unknown fault $fault; known: $ALL" >&2; exit 2 ;; esac
done
RUNS=${RUNS:-3}
RESULTS=${RESULTS:-target/kind/chaos-$(date +%Y%m%dT%H%M%S).tsv}
ENVELOPE=kind/chaos-envelope.tsv
for fault in $faults; do
    awk -F'\t' -v fault="$fault" '$1 == fault { found = 1 } END { exit !found }' "$ENVELOPE" ||
        { echo "no envelope for $fault in $ENVELOPE" >&2; exit 2; }
done
# Limits kept for runs in turn, three each.
SLOTS=20
WINDOW=30
# The gate's margins, as the header has them.
OVER_MARGIN=$((RATE * WINDOW * 5 / 100))
WITHIN_MARGIN=24
AFTER_MARGIN=$(((RATE * 10 + BURST) * 5 / 100))
HEAL_FACTOR=1.5
RUN_COLUMNS="run fault struck so sw ao aw s_over_200 s_over_429 s_over_other s_within_200 s_within_429 s_within_other a_over_200 a_over_429 a_over_other a_within_200 a_within_429 a_within_other heal_s generation after_s_200 after_a_200"

SERVICE=app.kubernetes.io/component=ratelimit,gateway.edgerush.dev/control-plane=edge
CONTROLLER=app.kubernetes.io/component=controller,gateway.edgerush.dev/control-plane=edge
OPERATOR=app.kubernetes.io/component=operator
proxies() { echo "app.kubernetes.io/component=proxy,gateway.edgerush.dev/data-plane=$1"; }

set_up "$version"

echo "== the service declared"
limits="$(limit warm 1000 1000)
$(for slot in $(seq -f %02g 1 $SLOTS); do
    limit "o$slot" "$RATE" "$BURST"
    limit "w$slot" "$RATE" "$BURST"
    limit "a$slot" "$RATE" "$BURST"
done)"
declared "$limits"
formed
served Served
reachable
for plane in sync async; do load "$plane" /warm 2 0.1 5 "$work/warm-$plane" "$work/never"; done
landed
pass "the service formed, both DataPlanes served by it and answering"
# Quiet, so that the warm keys are forgotten before the first run's owners are told apart.
sleep 5

on_node() { docker exec "$name-control-plane" "$@" </dev/null; }

# The running pods of selector $1 in namespace $2 (edge unless given), by name: "<name> <IP>"
# lines, those Terminating or without an address left out.
pods_of() {
    k -n "${2:-edge}" get pods -l "$1" \
        -o jsonpath='{range .items[*]}{.metadata.name} {.status.podIP} {.metadata.deletionTimestamp}{"\n"}{end}' |
        awk 'NF == 2 { print $1, $2 }' | sort
}
# The pid, on the node, of pod $1's process (namespace $2, edge unless given).
pid_of() {
    local id
    id=$(k -n "${2:-edge}" get pod "$1" -o jsonpath='{.status.containerStatuses[0].containerID}')
    [ -n "$id" ] && on_node crictl inspect --output go-template --template '{{.info.pid}}' "${id#*://}"
}
# Sends signal $1 to pod $2's process (namespace $3, edge unless given).
signal() {
    local pid
    pid=$(pid_of "$2" "${3:-edge}") || fail "pod $2's process not found"
    on_node kill -s "$1" "$pid"
}

# Gauge $2 of the scrape of the service pod at address $1.
gauge() {
    on_node curl -s --max-time 2 "http://$1:9090/metrics" | awk -v name="$2" '$1 == name { print $2; exit }'
}
# Keys owned by each service pod of `svc_ips`, in order: "<n> <n> <n>"; fails if one shows none.
owned() {
    local ip counts=() n
    for ip in "${svc_ips[@]}"; do
        n=$(gauge "$ip" edgerush_rate_limit_keys_owned) && [ -n "$n" ] || return 1
        counts+=("$n")
    done
    echo "${counts[*]}"
}
# The table every service pod serves, "<term> <version>", or nothing while one does not serve
# or they serve tables apart.
table_served() {
    local ip tables=""
    for ip in $(pods_of "$SERVICE" | awk '{ print $2 }'); do
        [ "$(gauge "$ip" edgerush_rate_limit_pod_serving)" = 1 ] || return 0
        tables+="$(gauge "$ip" edgerush_rate_limit_table_term) $(gauge "$ip" edgerush_rate_limit_table_version)"$'\n'
    done
    [ "$(sort -u <<<"$tables" | grep -c .)" = 1 ] && head -1 <<<"$tables"
    return 0
}

# Cuts service pod $1 off from addresses $2...: every packet between them dropped in the
# pod's network namespace. Kept in $work/cuts for `mend`.
cut_off() {
    local pod=$1 pid address
    shift
    pid=$(pid_of "$pod") || fail "pod $pod's process not found"
    for address in "$@"; do
        on_node nsenter -t "$pid" -n iptables -I INPUT -s "$address" -j DROP
        on_node nsenter -t "$pid" -n iptables -I OUTPUT -d "$address" -j DROP
        echo "$pid $address" >>"$work/cuts"
    done
}
mend() {
    [ -e "$work/cuts" ] || return 0
    local pid address
    while read -r pid address; do
        on_node nsenter -t "$pid" -n iptables -D INPUT -s "$address" -j DROP
        on_node nsenter -t "$pid" -n iptables -D OUTPUT -d "$address" -j DROP
    done <"$work/cuts"
    rm -f "$work/cuts"
}

# The control plane down and up again, each way.
ready_of() { k -n "$1" get deploy "$2" -o jsonpath='{.status.readyReplicas}' 2>/dev/null; }
stop_control_plane() {
    k -n edgerush-system scale deploy/edgerush-operator --replicas=0 >/dev/null
    until_true "[ -z \"\$(pods_of $OPERATOR edgerush-system)\" ]" 60 || fail "the operator never stopped"
    k -n edge scale deploy/edgerush-controller-edge --replicas=0 >/dev/null
    until_true "[ -z \"\$(pods_of $CONTROLLER)\" ]" 60 || fail "the controller never stopped"
}
start_control_plane() {
    k -n edge scale deploy/edgerush-controller-edge --replicas=1 >/dev/null
    k -n edgerush-system scale deploy/edgerush-operator --replicas=1 >/dev/null
}
paused_controllers=()
pause_control_plane() {
    local pod _
    while read -r pod _; do
        signal STOP "$pod"
        paused_controllers+=("$pod")
    done < <(pods_of "$CONTROLLER")
}
resume_control_plane() {
    local pod
    for pod in "${paused_controllers[@]}"; do signal CONT "$pod"; done
    paused_controllers=()
}

# Sends GETs of path $2 to DataPlane $1 from $3 clients, each a request every $4 s, a
# connection each, until file $6 is made; writes each request's send time (ns) and its
# answer's status, 000 where none came, a line each, to file $5. In the background.
sent() {
    local url="http://$node:$(node_port "$1")$2" pause=$4 out=$5 stop=$6
    : >"$out"
    for _ in $(seq 1 "$3"); do
        (
            while [ ! -e "$stop" ]; do
                when=$(date +%s%N)
                echo "$when $(curl -s -o /dev/null --max-time 5 -w '%{http_code}' -H "host: $1.example" "$url" || true)"
                sleep "$pause"
            done >>"$out"
        ) &
        load_pids+=($!)
    done
}
# File $1's answers to requests sent from $2 to $3 (ns): "<200s> <429s> <others>".
tally() {
    awk -v from="$2" -v to="$3" '$1 >= from && $1 < to { if ($2 == 200) ok++; else if ($2 == 429) no++; else other++ }
        END { printf "%d\t%d\t%d", ok, no, other }' "$1"
}
# Sleeps until $1 seconds past the window's start, `t0`.
at() {
    local wait
    wait=$(awk -v t0="$t0" -v s="$1" -v now="$(date +%s%N)" 'BEGIN { w = (t0 + s * 1e9 - now) / 1e9; print (w > 0 ? w : 0) }')
    sleep "$wait"
}

# Waits until the service has healed, as the header has it; prints the seconds from `t_end`
# to when its table was first seen as it then stayed.
heal() {
    local deadline=$(($(date +%s) + 300)) table held="" since=0 plane ok
    while [ "$(date +%s)" -lt "$deadline" ]; do
        ok=1
        [ "$(pods_of "$SERVICE" | grep -c .)" = 3 ] && service_ready &&
            [ "$(ready_of edgerush-system edgerush-operator)" = 1 ] &&
            [ "$(ready_of edge edgerush-controller-edge)" = 1 ] || ok=0
        for plane in sync async; do
            [ "$ok" = 1 ] && [ "$(ready_of edge "edgerush-proxy-$plane")" = "$PODS" ] && answers "$plane" || ok=0
        done
        table=""
        [ "$ok" = 1 ] && table=$(table_served)
        if [ -z "$table" ]; then
            held=""
        elif [ "$table" != "$held" ]; then
            held=$table
            since=$(date +%s%N)
        elif [ $(($(date +%s%N) - since)) -ge 3000000000 ]; then
            awk -v from="$t_end" -v to="$since" 'BEGIN { printf "%.1f", (to - from) / 1e9 }'
            return 0
        fi
        sleep 0.5
    done
    return 1
}

# What of fault $1's run, its results line $2, lies outside the fault's envelope by more than
# the margins: "<column> <value> outside <low>..<high>", comma-separated, or "-" for nothing.
outside() {
    awk -F'\t' -v fault="$1" -v line="$2" -v columns="$RUN_COLUMNS" -v over="$OVER_MARGIN" \
        -v within="$WITHIN_MARGIN" -v after="$AFTER_MARGIN" -v heal="$HEAL_FACTOR" '
        BEGIN {
            n = split(columns, name, " ")
            split(line, field, "\t")
            for (i = 1; i <= n; i++) value[name[i]] = field[i]
        }
        /^#/ { next }
        !header { for (i = 1; i <= NF; i++) column[i] = $i; header = NF; next }
        $1 == fault {
            found = 1
            for (i = 2; i <= header; i++) {
                c = column[i]
                if (split($i, range, "-") == 1) range[2] = range[1]
                if (c ~ /_over_200$/) { low = range[1] - over; high = range[2] + over }
                else if (c ~ /_over_other$/) { low = 0; high = range[2] + over }
                else if (c ~ /_within_/) { low = 0; high = range[2] + within }
                else if (c == "heal_s") { low = 0; high = range[2] * heal }
                else if (c ~ /^after_/) { low = range[1] - after; high = range[2] + after }
                else { out = out (out == "" ? "" : ", ") "unknown envelope column " c; continue }
                if (!(c in value) || value[c] + 0 < low || value[c] + 0 > high)
                    out = out (out == "" ? "" : ", ") c " " value[c] " outside " low ".." high
            }
        }
        END { if (!found) print "no envelope for " fault; else print (out == "" ? "-" : out) }
    ' "$ENVELOPE"
}

mkdir -p "$(dirname "$RESULTS")"
printf '%s\toutside\n' "$(tr ' ' '\t' <<<"$RUN_COLUMNS")" >"$RESULTS"
echo "== results to $RESULTS"

# Runs fault $1 as run $2.
run() {
    local fault=$1 n=$2 slot svc owners=() before after rose i key plane
    slot=$(printf %02d $(((n - 1) % SLOTS + 1)))
    local stop="$work/stop-$n"

    svc=$(pods_of "$SERVICE")
    mapfile -t svc_names < <(awk '{ print $1 }' <<<"$svc")
    mapfile -t svc_ips < <(awk '{ print $2 }' <<<"$svc")
    [ "${#svc_names[@]}" = 3 ] || fail "run $n: the service runs ${#svc_names[@]} pods: $svc"

    # The four loads, one at a time, each key's owner the pod whose keys owned rose; another's
    # falling, a key of before forgotten, tells nothing.
    for key in so sw ao aw; do
        before=$(owned) || fail "run $n: a service pod shows no keys owned"
        case $key in
            so) sent sync "/o$slot" 6 0.1 "$work/so" "$stop" ;;
            sw) sent sync "/w$slot" 2 0.1 "$work/sw" "$stop" ;;
            ao) sent async "/o$slot" 6 0.1 "$work/ao" "$stop" ;;
            aw) sent async "/w$slot" 2 0.1 "$work/aw" "$stop" ;;
        esac
        rose=()
        for _ in $(seq 1 25); do
            sleep 0.2
            after=$(owned) || fail "run $n: a service pod shows no keys owned"
            read -ra a <<<"$after"
            read -ra b <<<"$before"
            for i in 0 1 2; do [ "${a[$i]}" -gt "${b[$i]}" ] && rose+=("$i"); done
            [ "${#rose[@]}" = 0 ] || break
        done
        if [ "${#rose[@]}" = 1 ]; then owners+=("${rose[0]}"); else owners+=("?"); fi
    done
    [ "${owners[0]}" != "?" ] || fail "run $n ($fault): the key's owner not told apart"
    local owner=${owners[0]} owner_name=${svc_names[${owners[0]}]} struck="-" killed=()

    # A follower: owning none of the four keys if one does, else not the key.
    local follower=""
    for i in 0 1 2; do
        case " ${owners[*]} " in *" $i "*) ;; *) follower=$i; break ;; esac
    done
    if [ -z "$follower" ]; then
        for i in 0 1 2; do [ "$i" != "$owner" ] && { follower=$i; break; }; done
    fi
    local sync_pod async_pod async_owner=${owners[2]}
    sync_pod=$(pods_of "$(proxies sync)" | awk 'NR == 1')
    async_pod=$(pods_of "$(proxies async)" | awk 'NR == 1')
    [ "$async_owner" != "?" ] || async_owner=$owner

    t0=$(date +%s%N)
    case $fault in
        F0) ;;
        F1) at 10; signal KILL "$owner_name"; struck=$owner_name; killed=("$owner_name") ;;
        F2) at 10; signal KILL "${svc_names[$follower]}"; struck=${svc_names[$follower]}
            killed=("${svc_names[$follower]}") ;;
        F3) at 10; k -n edge delete pod "$owner_name" --wait=false >/dev/null; struck=$owner_name ;;
        F4) at 10
            signal KILL "${sync_pod%% *}"
            signal KILL "${async_pod%% *}"
            struck="${sync_pod%% *},${async_pod%% *}"
            killed=("${sync_pod%% *}" "${async_pod%% *}") ;;
        F5) at 10
            cut_off "$owner_name" "${sync_pod##* }"
            cut_off "${svc_names[$async_owner]}" "${async_pod##* }"
            struck="${sync_pod%% *},${async_pod%% *}"
            at 20; mend ;;
        F6) at 10
            for i in 0 1 2; do cut_off "${svc_names[$i]}" "${sync_pod##* }" "${async_pod##* }"; done
            struck="${sync_pod%% *},${async_pod%% *}"
            at 20; mend ;;
        F7) at 10
            local others=()
            for i in 0 1 2; do [ "$i" != "$owner" ] && others+=("${svc_ips[$i]}"); done
            for plane in sync async; do
                while read -r _ ip; do others+=("$ip"); done < <(pods_of "$(proxies "$plane")")
            done
            cut_off "$owner_name" "${others[@]}"
            struck=$owner_name
            at 20; mend ;;
        F8-stopped) at 5; stop_control_plane; struck=control-plane; at 30; start_control_plane ;;
        F8-hung) at 5; pause_control_plane; struck=control-plane; at 30; resume_control_plane ;;
        F9-stopped) at 5; stop_control_plane
            at 10; k -n edge delete pod "$owner_name" --wait=false >/dev/null
            struck="control-plane,$owner_name"
            at 25; start_control_plane ;;
        F9-hung) at 5; pause_control_plane
            at 10; k -n edge delete pod "$owner_name" --wait=false >/dev/null
            struck="control-plane,$owner_name"
            at 25; resume_control_plane ;;
        # The pid found first, and the short pause made on the node in one go: looking it up
        # again, or a second `docker exec`, would lengthen the pause past what it is to stay
        # under.
        F10-short) local pid
            pid=$(pid_of "$owner_name") || fail "pod $owner_name's process not found"
            at 10; on_node sh -c "kill -s STOP $pid; sleep 0.3; kill -s CONT $pid"; struck=$owner_name ;;
        F10-long) local pid
            pid=$(pid_of "$owner_name") || fail "pod $owner_name's process not found"
            at 10; on_node kill -s STOP "$pid"; at 15; on_node kill -s CONT "$pid"; struck=$owner_name ;;
    esac
    at "$WINDOW"
    t_end=$((t0 + WINDOW * 1000000000))
    touch "$stop"
    landed

    local healed
    healed=$(heal) || fail "run $n ($fault): the service never healed"
    local generation
    generation=$(naming | cut -d' ' -f1)

    # Each DataPlane limiting as one again: 10 s over a limit of the run's own.
    local after_stop="$work/after-stop-$n"
    sent sync "/a$slot" 6 0.1 "$work/as" "$after_stop"
    sent async "/a$slot" 6 0.1 "$work/aa" "$after_stop"
    sleep 10
    touch "$after_stop"
    landed

    local name_of=()
    for i in 0 1 2 3; do
        if [ "${owners[$i]}" = "?" ]; then name_of+=("?"); else name_of+=("${svc_names[${owners[$i]}]}"); fi
    done
    local line
    line="$n	$fault	$struck	${name_of[0]}	${name_of[1]}	${name_of[2]}	${name_of[3]}"
    for key in so sw ao aw; do line+="	$(tally "$work/$key" "$t0" "$t_end")"; done
    line+="	$healed	$generation	$(grep -c ' 200$' "$work/as" || true)	$(grep -c ' 200$' "$work/aa" || true)"
    local verdict
    verdict=$(outside "$fault" "$line")
    echo "$line	$verdict" >>"$RESULTS"
    echo "   run $n $fault: struck $struck; sync over $(tally "$work/so" "$t0" "$t_end" | tr '\t' /), within $(tally "$work/sw" "$t0" "$t_end" | tr '\t' /); async over $(tally "$work/ao" "$t0" "$t_end" | tr '\t' /), within $(tally "$work/aw" "$t0" "$t_end" | tr '\t' /) (200/429/other); healed in ${healed} s, generation $generation"
    if [ "$verdict" != "-" ]; then
        echo "   OUTSIDE kind's envelope: $verdict"
        outside_runs=$((outside_runs + 1))
    fi

    # Pods killed replaced, untimed: the kubelet restarts a container crashed again only after
    # a wait doubling from 10 s to 5 min, so a pod killed a second time would heal at its pace,
    # not the service's. A new pod's first restart is at once.
    if [ "${#killed[@]}" -gt 0 ]; then
        k -n edge delete pod "${killed[@]}" >/dev/null
        heal >/dev/null || fail "run $n ($fault): the service never healed with its killed pods replaced"
    fi

    # Quiet, so that this run's keys are forgotten before the next run's owners are told apart.
    sleep 5
}

n=0
outside_runs=0
for fault in $faults; do
    echo "== $fault"
    for _ in $(seq 1 "$RUNS"); do
        n=$((n + 1))
        run "$fault" "$n"
    done
done
[ "$outside_runs" = 0 ] || fail "$outside_runs of $n runs outside kind's envelope, written to $RESULTS"
pass "every fault run, $n runs, all within kind's envelope, written to $RESULTS"
