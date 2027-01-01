from html.parser import HTMLParser
from pathlib import Path
import unittest


class FormControls(HTMLParser):
    def __init__(self):
        super().__init__()
        self.controls = set()

    def handle_starttag(self, tag, attrs):
        if tag in ("button", "input", "select", "textarea", "fieldset", "output"):
            self.controls.update(v for k, v in attrs if k in ("id", "name"))


class DashboardTests(unittest.TestCase):
    def test_form_controls_do_not_shadow_form_methods(self):
        html = (Path(__file__).resolve().parents[1] / "src/dash.html").read_text()
        parser = FormControls()
        parser.feed(html)
        self.assertFalse(parser.controls & {"reset", "submit", "requestSubmit"})
        self.assertIn("clearFilters", parser.controls)
        self.assertIn('$("clearFilters").onclick', html)
