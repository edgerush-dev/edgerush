#!/usr/bin/env python3
"""Clients of examples/kubernetes/session-persistence, for kind/discovery.sh.

  sessions.py ask <port> <log>          ask until told to stop (SIGTERM), a line a request
  sessions.py judge <log> <pods> <grown> <rolled>
                                        whether every client was kept as the README says

<pods> holds what `kubectl get pods -w` said, a line each time a pod changed: its name, its
deletionTimestamp and its deletionGracePeriodSeconds, the last two once it is told to stop.
<grown> and <rolled> are when the scale-up was done and when the rollout was asked for, in
seconds since the epoch.
"""

import http.client
import signal
import sys
import threading
import time
from datetime import datetime

HOST = "cart.example.com"
ASKED = "/hostname"
# Clients that keep their cookie, each asking four times a second.
KEPT = 12
# How long the example's pods go on serving, and until they stop, in seconds.
FINISHING, STOPPED = 20, 30
# How long an EndpointSlice may take to reach the data plane, with a second's rounding.
HEARD = 3


def client(who, port, log, lock, stop):
    """Asks until `stop`; `who` keeps its cookie, but `new`, a new client each time."""
    cookie, connection = None, None
    while not stop.is_set():
        asked = time.time()
        status, pod, given = 0, "-", 0
        try:
            if connection is None:
                connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            headers = {"Host": HOST}
            if cookie:
                headers["Cookie"] = cookie
            connection.request("GET", ASKED, headers=headers)
            answer = connection.getresponse()
            body = answer.read().decode()
            status = answer.status
            set_cookie = answer.getheader("Set-Cookie")
            given = int(set_cookie is not None)
            if status == 200:
                pod = body.strip()
            if set_cookie and who != "new":
                cookie = set_cookie.split(";")[0]
        except (OSError, http.client.HTTPException) as error:
            pod = type(error).__name__
            connection.close()
            connection = None
        with lock:
            log.write(f"{asked:.3f} {who} {status} {pod} {given}\n")
            log.flush()
        stop.wait(0.1 if who == "new" else 0.25)


def ask(port, path):
    stop, lock = threading.Event(), threading.Lock()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    with open(path, "w", encoding="utf-8") as log:
        names = [f"client-{n}" for n in range(KEPT)] + ["new"]
        threads = [
            threading.Thread(target=client, args=(who, port, log, lock, stop)) for who in names
        ]
        for thread in threads:
            thread.start()
        while not stop.wait(1):
            pass
        for thread in threads:
            thread.join()


def told(path):
    """When each pod was told to stop: its deletionTimestamp less its grace period."""
    when = {}
    with open(path, encoding="utf-8") as pods:
        for line in pods:
            fields = line.split()
            if len(fields) == 3 and fields[0] not in when:
                at = datetime.fromisoformat(fields[1].replace("Z", "+00:00"))
                when[fields[0]] = at.timestamp() - int(fields[2])
    return when


def judge(path, pods, grown, rolled):
    wrong = []
    stopping = told(pods)
    with open(path, encoding="utf-8") as log:
        answers = [line.split() for line in log]
    answers = [(float(at), who, int(code), pod, int(gave)) for at, who, code, pod, gave in answers]
    failed = [answer for answer in answers if answer[2] != 200]
    if failed:
        wrong.append(f"{len(failed)} of {len(answers)} requests failed, the first {failed[0]}")
    answers = [answer for answer in answers if answer[2] == 200]
    if len(stopping) != 6:
        wrong.append(f"{len(stopping)} pods were told to stop, not 6")

    new = [answer for answer in answers if answer[1] == "new"]
    reached = {pod for at, _, _, pod, _ in new if grown <= at < rolled}
    if len(reached) != 6:
        wrong.append(f"new clients reached {len(reached)} of the 6 pods after the scale-up")
    late = [(pod, at - stopping[pod]) for at, _, _, pod, _ in new if pod in stopping]
    late = [(pod, after) for pod, after in late if after > HEARD]
    if late:
        wrong.append(f"{len(late)} new clients were sent to a pod told to stop, first {late[0]}")

    stayed = []
    for n in range(KEPT):
        who = f"client-{n}"
        own = [answer for answer in answers if answer[1] == who]
        went = [pod for i, (_, _, _, pod, _) in enumerate(own) if i == 0 or own[i - 1][3] != pod]
        gave = sum(answer[4] for answer in own)
        if len({pod for at, _, _, pod, _ in own if at < rolled}) != 1:
            wrong.append(f"{who} did not stay on one pod through the scale-up: {went}")
        elif len(went) != 2 or went[0] not in stopping or went[1] in stopping:
            wrong.append(f"{who} did not move once, from an old pod to a new one: {went}")
        elif gave != 2:
            wrong.append(f"{who} was given {gave} cookies, not one for each of its two pods")
        else:
            last = max(at for at, _, _, pod, _ in own if pod == went[0])
            stayed.append(last - stopping[went[0]])
    early = [after for after in stayed if not FINISHING - 1 <= after < STOPPED]
    if early:
        wrong.append(f"clients left a stopping pod after {early} s, not while it finished")

    for line in wrong:
        print(line)
    if wrong:
        return 1
    print(
        f"{len(answers)} requests, none failed; each of {KEPT} clients moved once, "
        f"{min(stayed):.0f} to {max(stayed):.0f} s after its pod was told to stop"
    )
    return 0


if __name__ == "__main__":
    if sys.argv[1] == "ask":
        ask(int(sys.argv[2]), sys.argv[3])
    else:
        sys.exit(judge(sys.argv[2], sys.argv[3], float(sys.argv[4]), float(sys.argv[5])))
