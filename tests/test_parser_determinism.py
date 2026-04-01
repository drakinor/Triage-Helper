from __future__ import annotations

import unittest

from src.ingest import IngestConfig, ingest_bytes


class TestParserDeterminism(unittest.TestCase):
    def test_same_input_same_output(self) -> None:
        payload = b'{"timestamp":"2026-03-30T10:00:00","operation":"UserLogin","message":"ok"}\n'
        config = IngestConfig.from_profile("strict", "UTC")

        first = ingest_bytes(payload, "sample.jsonl", config)
        second = ingest_bytes(payload, "sample.jsonl", config)

        self.assertEqual(first.events, second.events)
        self.assertEqual(first.rejects, second.rejects)


if __name__ == "__main__":
    unittest.main()
