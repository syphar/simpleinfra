# Load test

Replays legacy docs.rs nginx access logs against the new load balancer with
[GoReplay](https://github.com/buger/goreplay) (`gor`, tested with 1.3.3). The
legacy nginx only sees what Fastly passes to the origin, so the replay
reproduces the origin load 1:1, except for searches (see below). Only GET and
HEAD requests are replayed, since the log has no request bodies.

## Before running

- The new environment has the full prod database, S3 is in sync, and the
  build queue and builds are locked.
- Once the load balancer only accepts Fastly (`restrict_ingress_to_fastly`,
  `require_origin_auth`), allow the `gor` machine's IP and add
  `--http-set-header "x-origin-auth: <value>"`.
- Run `gor` in the load balancer's region, so client latency stays small.

## Run

```sh
# one record per request, timestamps taken from the log; .gz files work too,
# pass them oldest first
./nginx-to-gor.py access.log.2.gz access.log.1 access.log > requests.gor

# replay at real speed (SPEED=200% is 2x)
./replay.sh requests.gor
```

`replay.sh` prints a summary at the end, also after Ctrl-C: start and end time
(UTC, for Datadog), requests sent and the rate, max open requests and queue,
and whether the replay fell behind schedule.

- `--input-file-read-depth 10000`: `gor` reads at most that many records
  ahead and refills every 100ms, so the default of 100 caps any replay at
  ~1,000 requests per second, without a queue showing.
- `gor` replaces the Host header with the `--output-http` host, which is
  what the load balancer's listener rule expects.
- `--output-http-timeout 130s`: above prod's request timeout of 120s, so slow
  requests end with docs.rs's own timeout (a 5xx in Datadog) rather than
  `gor` giving up (a 460), and p95 stays measurable on cold caches.
- `--http-disallow-url '^/releases/search'` skips searches: docs.rs forwards
  them to the real crates.io, where all docs.rs requests with the token share
  one rate limit. Exceeding it could block live docs.rs too. Keep this in
  every run.
- `gor` reads gzipped input (`requests.gor.gz`) as it is; write one with
  `nginx-to-gor ... | pigz -1 > requests.gor.gz`.
- `--input-file-dry-run` prints the record count and replay duration without
  sending anything. `--input-file-loop` repeats the file.
- The default speed, `100%`, replays at the log's own pace, gaps included. Don't pass
  `--input-file-max-wait`, which shortens gaps.

### Workers

Open requests are rate × latency. The settings above are sized for up to
5k requests per second at a few hundred ms, so about 1,000–1,500 open:

- `--output-http-workers-min 500`: the converter sends each second's requests
  in 10 bursts (500 each at 5k/s), so start with that many.
- `--output-http-workers 5000`: a cap well above normal need. Each worker
  holds a connection, so `ulimit -n` must be above ~5,100. Without it, a
  slow origin makes `gor` open thousands of connections and the slowness
  only shows as latency. With it, requests queue up and the replay falls
  behind, which the stats show.

### Reading the stats

`--stats --output-http-stats` prints every 5s:

```
output_http:latest,mean,max,count,count/second,gcount
```

- `count/second` is the rate sent; compare it with the log's rate for the
  window (e.g. 1,400/s for the busiest hour of a normal day at `100%`).
- `latest,mean,max` is the send queue. Near 0 means on schedule. If it
  grows, all workers are busy: the origin is too slow, or the cap too low.
  At 1,000 (`--output-http-queue-len`) `gor` stops reading the file; it
  never catches up, so the replay is behind schedule from then on.
- `gcount` is goroutines, roughly the open requests.
- Errors and timeouts aren't counted; `--verbose 1` logs them.

Latencies and status codes come from Datadog: load balancer
`target_response_time` (measured server side, like nginx's `$request_time`)
and status codes, APM per endpoint, ECS CPU and memory, RDS. Load balancer
metrics are per minute and arrive a few minutes late.

nginx logs whole seconds; the converter spreads each second's requests over
10 slots. `gor` sleeps from one record to the next, and one slot per request
fell ~3% behind at 500/s in a local test.

## Shorter runs

`gor` has `--exit-after <duration>` for a fixed duration, but no request
count limit. For a count or a time window, convert only part of the log:

```sh
# replay for 30 minutes, then stop
./replay.sh requests.gor --exit-after 30m

# the first 100k requests
zcat access.log.2.gz | head -n 100000 | ./nginx-to-gor.py /dev/stdin > first-100k.gor

# one hour of the log, e.g. 14:00-14:59 UTC
zcat access.log.2.gz | grep -F '[25/Dec/2026:14:' | ./nginx-to-gor.py /dev/stdin > hour.gor
```

Start at 1x with a peak hour, then raise the speed to find the headroom
(`SPEED=300%` of a normal hour is about a crawler day). Check that the machine
running `gor` isn't the bottleneck.

Test the converter with `python3 -m unittest test_nginx_to_gor.py`.

`nginx-to-gor/` is a Rust port with the same output (apart from the request
IDs), about 4x faster: a day of logs (92M requests) takes ~55s instead of
minutes. Decompressing with `pigz -dc access.log.2.gz | ... /dev/stdin` halves
that again.

```sh
cargo run --release -p nginx-to-gor -- access.log.2.gz access.log.1 access.log > requests.gor
```
