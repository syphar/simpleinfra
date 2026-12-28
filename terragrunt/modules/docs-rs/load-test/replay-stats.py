#!/usr/bin/env python3
"""GoReplay middleware that reports how the replay keeps up with the log.

Run gor with `--output-http-track-response --middleware "./replay-stats.py 200"`,
where 200 is the same speed in percent as in `--input-file 'requests.gor|200%'`.
Requests pass through unchanged. Every 10 seconds it prints to stderr:

- lag: how far the latest sent request is behind its nginx timestamp, scaled
  by the speed, relative to the first request (0 means on schedule)
- rps and latency percentiles of the responses in that window
- status classes, and requests still waiting for a response (failed and timed
  out requests stay in there, since gor reports no response for them)
"""

import sys
import time

REPORT_EVERY = 10


def percentile(values, p):
    return values[min(len(values) - 1, len(values) * p // 100)] if values else 0


def main():
    speed = int(sys.argv[1]) / 100 if len(sys.argv) > 1 else 1.0
    scheduled = {}  # request id -> nginx timestamp (ns)
    origin = None  # (first send time, its nginx timestamp)
    window, statuses, lag, max_lag = [], {}, 0.0, 0.0
    last_report = time.monotonic()

    for line in sys.stdin.buffer:
        # Each message is hex(meta + payload); only the start is needed.
        head = bytes.fromhex(line[:512].decode()) if len(line) > 512 else bytes.fromhex(line[:-1].decode())
        meta, _, payload = head.partition(b"\n")
        kind, rid, timing, extra = meta.split(b" ")[:4]

        if kind == b"1":
            scheduled[rid] = int(timing)
            sys.stdout.buffer.write(line)  # pass the request on to the outputs
            sys.stdout.flush()
        elif kind == b"3" and rid in scheduled:
            # Replayed response: timing is the send time, extra the round trip
            # (gor 1.3.3 swaps the names of its own fields, not the values).
            logged, sent = scheduled.pop(rid), int(timing)
            origin = origin or (sent, logged)
            lag = ((sent - origin[0]) - (logged - origin[1]) / speed) / 1e9
            max_lag = max(max_lag, lag)
            window.append(int(extra) / 1e6)
            status = payload.split(b" ", 2)[1][:1] + b"xx" if payload.startswith(b"HTTP/") else b"?"
            statuses[status] = statuses.get(status, 0) + 1

        now = time.monotonic()
        if now - last_report >= REPORT_EVERY:
            window.sort()
            codes = " ".join(f"{k.decode()}={v}" for k, v in sorted(statuses.items()))
            print(
                f"lag={lag:.1f}s max={max_lag:.1f}s rps={len(window) / (now - last_report):.0f} "
                f"p50={percentile(window, 50):.0f}ms p95={percentile(window, 95):.0f}ms "
                f"p99={percentile(window, 99):.0f}ms {codes} waiting={len(scheduled)}",
                file=sys.stderr,
                flush=True,
            )
            window, statuses, max_lag, last_report = [], {}, lag, now


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, BrokenPipeError):
        pass  # Ctrl-C reaches gor and this middleware; gor's exit closes the pipe
