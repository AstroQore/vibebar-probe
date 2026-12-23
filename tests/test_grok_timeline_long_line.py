import json
import tempfile
import unittest
from pathlib import Path

from vibebar_probe import scanner


class GrokTimelineLongLineTests(unittest.TestCase):
    def test_over_long_line_is_skipped_and_later_lines_are_read(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.jsonl"
            long_line = json.dumps({"note": "x" * (scanner.GROK_METADATA_BYTES + 10)})
            path.write_text("\n".join([
                json.dumps({"model": "example-a"}),
                long_line,
                json.dumps({"model": "example-b"}),
                '{"model": "partial',
            ]))
            values = [value for _, value in scanner._jsonl(path)]
        self.assertEqual(values, [{"model": "example-a"}, {"model": "example-b"}])

    def test_over_long_last_line_ends_the_read(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.jsonl"
            long_line = json.dumps({"note": "x" * (scanner.GROK_METADATA_BYTES + 10)})
            path.write_text("\n".join([json.dumps({"model": "example-a"}), long_line]))
            values = [value for _, value in scanner._jsonl(path)]
        self.assertEqual(values, [{"model": "example-a"}])


if __name__ == "__main__":
    unittest.main()
