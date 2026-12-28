//! Convert legacy docs.rs nginx access logs into a GoReplay (`gor`) input file.
//!
//! Rust port of `../nginx-to-gor.py`, with the same output except for the
//! request IDs (a counter here, random there). Expects the legacy log_format:
//!
//!     '$remote_addr - $remote_user [$time_local] "$request" $status
//!      $body_bytes_sent $request_time "$http_referer" "$http_user_agent"'
//!
//! Only GET and HEAD requests are kept: the log has no request bodies.
//!
//! Usage: nginx-to-gor access.log.2.gz access.log.1 access.log > requests.gor
//!
//! Files ending in `.gz` (rotated logs) are read compressed. Pass files oldest
//! first: `gor` replays in file order and only sorts small reorderings.

use flate2::read::MultiGzDecoder;
use std::env;
use std::fs::File;
use std::io::{self, BufRead, BufReader, BufWriter, Read, Write};
use std::process;

// nginx logs whole seconds; spread each second's requests over 10 slots.
// gor sleeps between records and never catches up, so one sleep per request
// drifted ~3% behind at 500 rps; 10 sleeps per second keep it on schedule.
const SLOTS: usize = 10;
const SEPARATOR: &[u8] = "\n🐵🙈🙉\n".as_bytes();

struct Request<'a> {
    time: &'a [u8],
    method: &'a [u8],
    path: &'a [u8],
    referer: &'a [u8],
    agent: &'a [u8],
}

/// Python's `\s` for bytes; `u8::is_ascii_whitespace` leaves out \x0b.
fn is_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)
}

/// Takes the longest non-empty prefix matching `f`.
fn take1<'a>(s: &mut &'a [u8], f: impl Fn(u8) -> bool) -> Option<&'a [u8]> {
    let n = s.iter().position(|&c| !f(c)).unwrap_or(s.len());
    if n == 0 {
        return None;
    }
    let (head, rest) = s.split_at(n);
    *s = rest;
    Some(head)
}

fn lit(s: &mut &[u8], prefix: &[u8]) -> Option<()> {
    *s = s.strip_prefix(prefix)?;
    Some(())
}

/// Takes everything before `end`, leaving `end` in place.
fn until<'a>(s: &mut &'a [u8], end: u8) -> Option<&'a [u8]> {
    let n = s.iter().position(|&c| c == end)?;
    let (head, rest) = s.split_at(n);
    *s = rest;
    Some(head)
}

/// Same rules as the Python regex.
fn parse(line: &[u8]) -> Option<Request<'_>> {
    let s = &mut &line[..];
    let digit = |c: u8| c.is_ascii_digit();
    let digit_or_dot = |c: u8| c.is_ascii_digit() || c == b'.';

    take1(s, |c| !is_space(c))?;
    lit(s, b" - ")?;
    take1(s, |c| !is_space(c))?;
    lit(s, b" [")?;
    let time = until(s, b']').filter(|t| !t.is_empty())?;
    lit(s, b"] \"")?;
    let method = [&b"GET"[..], b"HEAD"]
        .into_iter()
        .find(|m| s.starts_with(m) && s.get(m.len()) == Some(&b' '))?;
    *s = &s[method.len() + 1..];
    let path = take1(s, |c| !is_space(c))?;
    lit(s, b" HTTP/")?;
    take1(s, digit_or_dot)?;
    lit(s, b"\" ")?;
    take1(s, digit).filter(|status| status.len() == 3)?;
    lit(s, b" ")?;
    take1(s, digit)?;
    lit(s, b" ")?;
    take1(s, digit_or_dot)?;
    lit(s, b" \"")?;
    let referer = until(s, b'"')?;
    lit(s, b"\" \"")?;
    let agent = until(s, b'"')?;
    lit(s, b"\"")?;
    s.is_empty().then_some(Request {
        time,
        method,
        path,
        referer,
        agent,
    })
}

/// Parses `28/Dec/2026:04:53:05 +0000` into Unix seconds.
fn parse_time(t: &[u8]) -> Option<i64> {
    let num = |r: std::ops::Range<usize>| -> Option<i64> {
        let part = t.get(r)?;
        part.iter()
            .all(u8::is_ascii_digit)
            .then(|| part.iter().fold(0, |n, &c| n * 10 + i64::from(c - b'0')))
    };
    if t.len() != 26
        || t[2] != b'/'
        || t[6] != b'/'
        || t[11] != b':'
        || t[14] != b':'
        || t[17] != b':'
        || t[20] != b' '
    {
        return None;
    }
    const MONTHS: [&[u8]; 12] = [
        b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct", b"Nov",
        b"Dec",
    ];
    let month = MONTHS.iter().position(|m| *m == &t[3..6])? as i64 + 1;
    let (day, year) = (num(0..2)?, num(7..11)?);
    let (hour, minute, second) = (num(12..14)?, num(15..17)?, num(18..20)?);
    let sign = match t[21] {
        b'+' => 1,
        b'-' => -1,
        _ => return None,
    };
    let offset = sign * (num(22..24)? * 3600 + num(24..26)? * 60);
    // days since 1970-01-01, from Howard Hinnant's days_from_civil
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let days = era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468;
    Some(days * 86_400 + hour * 3600 + minute * 60 + second - offset)
}

fn write_request(buf: &mut Vec<u8>, r: &Request) {
    // `gor` replaces Host with the --output-http target.
    for part in [
        r.method,
        b" ",
        r.path,
        b" HTTP/1.1\r\nHost: docs.rs\r\nUser-Agent: ",
        r.agent,
    ] {
        buf.extend_from_slice(part);
    }
    if !r.referer.is_empty() && r.referer != b"-" {
        buf.extend_from_slice(b"\r\nReferer: ");
        buf.extend_from_slice(r.referer);
    }
    buf.extend_from_slice(b"\r\n\r\n");
}

struct Converter<W: Write> {
    out: W,
    next_id: u64,
    written: u64,
    skipped: u64,
}

impl<W: Write> Converter<W> {
    /// Writes one gor record per request.
    fn convert(&mut self, mut input: impl BufRead) -> io::Result<()> {
        let mut line = Vec::new();
        let (mut last_time, mut ts) = (Vec::new(), None);
        // requests of the current second, back to back, and where each ends
        let (mut second, mut batch, mut ends) = (0, Vec::new(), Vec::new());

        loop {
            line.clear();
            if input.read_until(b'\n', &mut line)? == 0 {
                break;
            }
            let trimmed = line.len()
                - line
                    .iter()
                    .rev()
                    .take_while(|&&c| c == b'\r' || c == b'\n')
                    .count();
            let Some(r) = parse(&line[..trimmed]) else {
                self.skipped += 1;
                continue;
            };
            if r.time != last_time {
                last_time = r.time.to_vec();
                ts = parse_time(r.time).map(|s| s * 1_000_000_000);
            }
            let Some(ts) = ts else {
                self.skipped += 1;
                continue;
            };
            if ts != second {
                self.flush(second, &batch, &ends)?;
                (second, batch, ends) = (ts, Vec::new(), Vec::new());
            }
            write_request(&mut batch, &r);
            ends.push(batch.len());
            self.written += 1;
        }
        self.flush(second, &batch, &ends)
    }

    fn flush(&mut self, second: i64, batch: &[u8], ends: &[usize]) -> io::Result<()> {
        let mut start = 0;
        for (i, &end) in ends.iter().enumerate() {
            let ts = second + (i * SLOTS / ends.len()) as i64 * (1_000_000_000 / SLOTS as i64);
            writeln!(self.out, "1 {:024x} {ts} 0", self.next_id)?;
            self.out.write_all(&batch[start..end])?;
            self.out.write_all(SEPARATOR)?;
            self.next_id += 1;
            start = end;
        }
        Ok(())
    }
}

fn main() -> io::Result<()> {
    let paths: Vec<String> = env::args().skip(1).collect();
    if paths.is_empty() {
        eprintln!("usage: nginx-to-gor access.log.2.gz access.log.1 access.log > requests.gor");
        process::exit(1);
    }
    let mut conv = Converter {
        out: BufWriter::with_capacity(1 << 20, io::stdout().lock()),
        next_id: 0,
        written: 0,
        skipped: 0,
    };
    for path in &paths {
        let file = File::open(path)?;
        let reader: Box<dyn Read> = if path.ends_with(".gz") {
            Box::new(MultiGzDecoder::new(file))
        } else {
            Box::new(file)
        };
        conv.convert(BufReader::with_capacity(1 << 20, reader))?;
    }
    conv.out.flush()?;
    eprintln!(
        "{} requests written, {} lines skipped",
        conv.written, conv.skipped
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOG: &[u8] = br#"1.2.3.4 - - [28/Dec/2026:04:53:05 +0000] "GET /serde/latest/serde/ HTTP/1.1" 200 1234 0.012 "-" "Mozilla/5.0"
1.2.3.4 - - [28/Dec/2026:04:53:05 +0000] "HEAD /crate/tokio HTTP/1.1" 301 0 0.001 "https://docs.rs/" "curl/8.0"
1.2.3.4 - - [28/Dec/2026:04:53:06 +0000] "POST /crate/x/1.0/rebuild HTTP/1.1" 200 0 0.100 "-" "x"
1.2.3.4 - - [28/Dec/2026:04:53:06 +0000] "\x16\x03\x01" 400 150 0.000 "-" "-"
"#;

    #[test]
    fn convert() {
        let mut conv = Converter {
            out: Vec::new(),
            next_id: 0,
            written: 0,
            skipped: 0,
        };
        conv.convert(LOG).unwrap();
        assert_eq!((conv.written, conv.skipped), (2, 2));
        let out = String::from_utf8(conv.out).unwrap();
        let records: Vec<&str> = out.split("\n🐵🙈🙉\n").filter(|r| !r.is_empty()).collect();
        // Both requests share a second, so they are spread 0.5s apart.
        assert!(records[0].starts_with("1 000000000000000000000000 1798433585000000000 0\nGET /serde/latest/serde/ HTTP/1.1\r\n"));
        assert!(records[1].starts_with("1 000000000000000000000001 1798433585500000000 0\nHEAD "));
        assert!(records[1].ends_with("Referer: https://docs.rs/\r\n\r\n"));
    }

    #[test]
    fn time_with_offset() {
        assert_eq!(
            parse_time(b"28/Dec/2026:05:53:05 +0100"),
            Some(1_798_433_585)
        );
        assert_eq!(
            parse_time(b"29/Feb/2024:00:00:00 +0000"),
            Some(1_709_164_800)
        );
        assert_eq!(parse_time(b"28/Foo/2026:05:53:05 +0100"), None);
    }
}
