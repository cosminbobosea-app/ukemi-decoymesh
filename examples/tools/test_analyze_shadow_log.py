import io
import json
import unittest

import analyze_shadow_log as tool


class TestAnalyzeShadowLog(unittest.TestCase):
    def test_detects_2xx_collision_in_nginx_log(self):
        sample = "\n".join([
            '198.51.100.1 - - [28/Dec/2026:10:00:00 +0000] "GET /.env HTTP/1.1" 404 19 "-" "curl/8.5.0"',
            '198.51.100.2 - - [28/Dec/2026:10:01:00 +0000] "GET /openapi.json HTTP/1.1" 200 1024 "-" "Mozilla/5.0"',
        ])
        rep = tool.analyze_lines(io.StringIO(sample))
        self.assertFalse(rep["safe_to_enforce"])
        self.assertEqual(rep["paths"]["/.env"]["collision_risk"], False)
        self.assertEqual(rep["paths"]["/openapi.json"]["collision_risk"], True)
        self.assertEqual(len(rep["collision_warnings"]), 1)

    def test_safe_when_only_404_in_json_logs(self):
        sample = "\n".join([
            json.dumps({"request": {"client_ip": "203.0.113.5", "uri": "/.env?x=1", "headers": {"User-Agent": ["scanner"]}}, "status": 404}),
            json.dumps({"ClientHost": "203.0.113.6", "RequestPath": "/.git/config", "DownstreamStatus": 404, "request_User-Agent": "bot"}),
            json.dumps({"request": {"uri": "/bad"}, "status": "not-an-int"}),
        ])
        rep = tool.analyze_lines(io.StringIO(sample))
        self.assertTrue(rep["safe_to_enforce"])
        self.assertEqual(rep["lines_parsed"], 2)
        self.assertEqual(rep["paths"]["/.env"]["unique_ips"], 1)


if __name__ == "__main__":
    unittest.main()
