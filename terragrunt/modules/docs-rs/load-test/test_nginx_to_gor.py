import importlib.util
import io
import pathlib
import unittest

spec = importlib.util.spec_from_file_location("nginx_to_gor", pathlib.Path(__file__).with_name("nginx-to-gor.py"))
assert spec and spec.loader
nginx_to_gor = importlib.util.module_from_spec(spec)
spec.loader.exec_module(nginx_to_gor)

LOG = b"""1.2.3.4 - - [28/Dec/2026:04:53:05 +0000] "GET /serde/latest/serde/ HTTP/1.1" 200 1234 0.012 "-" "Mozilla/5.0"
1.2.3.4 - - [28/Dec/2026:04:53:05 +0000] "HEAD /crate/tokio HTTP/1.1" 301 0 0.001 "https://docs.rs/" "curl/8.0"
1.2.3.4 - - [28/Dec/2026:04:53:06 +0000] "POST /crate/x/1.0/rebuild HTTP/1.1" 200 0 0.100 "-" "x"
1.2.3.4 - - [28/Dec/2026:04:53:06 +0000] "\\x16\\x03\\x01" 400 150 0.000 "-" "-"
"""


class ConvertTest(unittest.TestCase):
    def test_convert(self):
        out = io.BytesIO()
        self.assertEqual(nginx_to_gor.convert(LOG.splitlines(keepends=True), out), (2, 2))
        records = out.getvalue().split(nginx_to_gor.SEPARATOR)[:-1]
        meta = [r.split(b"\n", 1)[0].split() for r in records]
        # Both requests share a second, so they are spread 0.5s apart.
        self.assertEqual([int(m[2]) for m in meta], [1798433585_000000000, 1798433585_500000000])
        self.assertIn(b"GET /serde/latest/serde/ HTTP/1.1\r\n", records[0])
        self.assertIn(b"Referer: https://docs.rs/\r\n", records[1])
        self.assertTrue(records[1].endswith(b"\r\n\r\n"))


if __name__ == "__main__":
    unittest.main()
