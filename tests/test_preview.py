"""Smoke checks for the offline panel generator; no kernel or network needed."""
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "preview_panel", ROOT / "scripts" / "preview_panel.py")
preview = importlib.util.module_from_spec(spec)
spec.loader.exec_module(preview)


class PreviewTests(unittest.TestCase):
    def test_existing_panel_reused(self):
        source = preview.PANEL.read_text(encoding="utf-8")
        generated = preview.build_preview(source)
        self.assertIn("Offline preview", generated)
        self.assertIn("connect-src 'none'", generated)
        self.assertIn("window.fetch", generated)
        self.assertIn("window.EventSource", generated)
        self.assertIn("function guncelle()", generated)
        self.assertLess(generated.index("window.fetch"), generated.index("function guncelle()"))
        self.assertIn("192.0.2.10", generated)

    def test_missing_markup_fails_closed(self):
        with self.assertRaises(ValueError):
            preview.build_preview("<html></html>")

    def test_no_network_in_fixture(self):
        self.assertNotIn("http://", preview.FIXTURE)
        self.assertNotIn("https://", preview.FIXTURE)
        self.assertIn('url !== "/api/stats"', preview.FIXTURE)
        self.assertIn('url !== "/api/events"', preview.FIXTURE)


if __name__ == "__main__":
    unittest.main()
