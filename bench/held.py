#!/usr/bin/env python3
"""What held HTTP/3 connections cost: bench/run.sh's held_h3 weighs the proxy only once
every connection has been answered once.

h2load brings thousands of HTTP/3 connections up over many seconds, so a proxy weighed at
a fixed time counts only some of them, and comes out low (#679). Its resident memory is
sampled through the load instead, and the figure is the median of the samples taken after
h2load's last first answer, its longest `time to 1st byte`: all of them were up by then,
since h2load starts every connection at once. Too few such samples, or a request that
failed, give no figure, and the `.out` says why.

    held.py LOAD SAMPLES QUIET_KB COUNT

LOAD is h2load's output; SAMPLES, a line a sample of the seconds since the load began and
the proxy's resident KiB.
"""

import re
import statistics
import sys

# Samples after the last first answer the figure needs, five seconds apart: what shows the
# memory has stopped rising rather than catching it on the way up.
FEWEST = 3

UNITS = {"us": 1e-6, "ms": 1e-3, "s": 1.0}


def last_first_answer(text):
    """h2load's longest time to a first byte, in seconds, or None with no summary."""
    found = re.search(r"^time to 1st byte:\s+\S+\s+([\d.]+)(us|ms|s)\s", text, re.MULTILINE)
    if not found:
        return None
    return round(float(found.group(1)) * UNITS[found.group(2)], 9)


def requests(text):
    """h2load's count of the requests that succeeded and that failed, or None."""
    found = re.search(r"^requests: .* (\d+) succeeded, (\d+) failed,", text, re.MULTILINE)
    return (int(found.group(1)), int(found.group(2))) if found else None


def weigh(samples, last):
    """The median of the resident KiB sampled after `last`, or None with too few of them."""
    after = [kib for seconds, kib in samples if seconds > last]
    if len(after) < FEWEST:
        return None
    return int(statistics.median(after))


def out(text, samples, quiet, count):
    """The lines of held_h3's `.out`, after its kind and connections."""
    asked, last = requests(text), last_first_answer(text)
    lines = [f"rss_quiet_kb {quiet}"]
    if asked is None or last is None:
        return lines + ["unsettled h2load gave no summary"]
    answered, failed = asked
    lines += [f"answered {answered}", f"last_first_answer_s {last:g}"]
    if failed:
        return lines + [f"unsettled {failed} requests failed"]
    held = weigh(samples, last)
    if held is None:
        after = sum(1 for seconds, _ in samples if seconds > last)
        return lines + [
            f"unsettled the last connection was first answered at {last:g} s,"
            f" with {after} samples after it where {FEWEST} are needed"
        ]
    return lines + [
        f"rss_held_kb {held}",
        f"per_connection_bytes {(held - quiet) * 1024 // count}",
    ]


def main(load, samples, quiet, count):
    with open(load, encoding="utf-8", errors="replace") as file:
        text = file.read()
    with open(samples, encoding="utf-8") as file:
        read = [(float(seconds), int(kib)) for seconds, kib in
                (line.split() for line in file if line.strip())]
    print("\n".join(out(text, read, int(quiet), int(count))))


if __name__ == "__main__":
    main(*sys.argv[1:5])
