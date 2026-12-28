#!/usr/bin/env python3
"""Convert legacy docs.rs nginx access logs into a GoReplay (`gor`) input file.

Expects the legacy log_format:

    '$remote_addr - $remote_user [$time_local] "$request" $status
     $body_bytes_sent $request_time "$http_referer" "$http_user_agent"'

Only GET and HEAD requests are kept: the log has no request bodies.

Usage: nginx-to-gor.py access.log.2.gz access.log.1 access.log > requests.gor

Files ending in `.gz` (rotated logs) are read compressed. Pass files oldest
first: `gor` replays in file order and only sorts small reorderings.
"""

import gzip
import re
import secrets
import sys
from datetime import datetime

LINE = re.compile(
    rb'^\S+ - \S+ \[(?P<time>[^\]]+)\] "(?P<method>GET|HEAD) (?P<path>\S+) HTTP/[\d.]+" '
    rb'\d{3} \d+ [\d.]+ "(?P<referer>[^"]*)" "(?P<agent>[^"]*)"$'
)
SLOTS = 10
SEPARATOR = "\n🐵🙈🙉\n".encode()


def request(method, path, referer, agent):
    # `gor` replaces Host with the --output-http target.
    headers = [b"Host: docs.rs", b"User-Agent: " + agent]
    if referer not in (b"", b"-"):
        headers.append(b"Referer: " + referer)
    return method + b" " + path + b" HTTP/1.1\r\n" + b"\r\n".join(headers) + b"\r\n\r\n"


def convert(lines, out):
    """Write one gor record per request; returns (written, skipped)."""
    written = skipped = 0
    # nginx logs whole seconds; spread each second's requests over 10 slots.
    # gor sleeps between records and never catches up, so one sleep per request
    # drifted ~3% behind at 500 rps; 10 sleeps per second keep it on schedule.
    second, batch = 0, []
    second_text, ts = None, 0

    def flush():
        for i, raw in enumerate(batch):
            ts = second + i * SLOTS // len(batch) * (1_000_000_000 // SLOTS)
            out.write(b"1 %s %d 0\n" % (secrets.token_hex(12).encode(), ts) + raw + SEPARATOR)

    for line in lines:
        m = LINE.match(line.rstrip(b"\r\n"))
        if not m:
            skipped += 1
            continue
        if m["time"] != second_text:  # strptime is slow; lines come in order
            second_text = m["time"]
            ts = int(datetime.strptime(second_text.decode(), "%d/%b/%Y:%H:%M:%S %z").timestamp()) * 1_000_000_000
        if ts != second:
            flush()
            second, batch = ts, []
        batch.append(request(m["method"], m["path"], m["referer"], m["agent"]))
        written += 1
    flush()
    return written, skipped


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    written = skipped = 0
    for path in sys.argv[1:]:
        with (gzip.open if path.endswith(".gz") else open)(path, "rb") as f:
            w, s = convert(f, sys.stdout.buffer)
        written, skipped = written + w, skipped + s
    print(f"{written} requests written, {skipped} lines skipped", file=sys.stderr)


if __name__ == "__main__":
    main()
