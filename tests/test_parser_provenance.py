from __future__ import annotations

import unittest

from src.ingest import IngestConfig, ingest_bytes


class TestParserProvenance(unittest.TestCase):
    def test_event_contains_forensic_fields(self) -> None:
        payload = b'{"timestamp":"2026-03-30T10:00:00","operation":"UserLogin","message":"ok"}\n'
        config = IngestConfig.from_profile("strict", "UTC")

        result = ingest_bytes(payload, "sample.jsonl", config)
        self.assertEqual(len(result.events), 1)

        event = result.events[0]
        self.assertIn("file_sha256", event)
        self.assertIn("schema_version", event)
        self.assertIn("parser_id", event)
        self.assertIn("reason_codes", event)
        self.assertIn("timestamp_parse_method", event)
        self.assertTrue(event["reason_codes"])


if __name__ == "__main__":
    unittest.main()
