"""python3 -m unittest scripts/ghostlane/test_core_release.py"""
import importlib.util
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location("core_release", Path(__file__).with_name("core-release.py"))
core = importlib.util.module_from_spec(spec)
spec.loader.exec_module(core)


class CoreRelease(unittest.TestCase):
    def test_a_version_is_three_numbers(self):
        self.assertEqual(core.number("v1.0.558"), (1, 0, 558))
        self.assertEqual(core.number("1.0.558"), (1, 0, 558))
        self.assertIsNone(core.number("nightly"))
        self.assertIsNone(core.number("v0.6.1-rc.1"))

    def test_only_what_came_after_the_newest_core_oldest_first(self):
        app = ["nightly", "v1.0.1000", "v1.0.558", "v1.0.556", "v1.0.559"]
        self.assertEqual(core.missing(app, ["1.0.503", "1.0.556"]), ["v1.0.558", "v1.0.559", "v1.0.1000"])
        self.assertEqual(core.missing(["v1.0.556"], ["1.0.556"]), [])

    def test_without_a_numbered_core_it_stops(self):
        with self.assertRaises(SystemExit):
            core.missing(["v1.0.558"], [])

    def test_the_pin_file_names_one_commit(self):
        line = "GHOSTLANE_CORE_COMMIT=" + "a" * 40
        self.assertEqual(core.pin_of(f"# Before it: {'b' * 40}\n{line}\n"), "a" * 40)
        for text in ("", f"{line}\n{line}\n", "GHOSTLANE_CORE_COMMIT=main\n"):
            with self.assertRaises(SystemExit):
                core.pin_of(text)

    def test_an_entry_is_told_once_whatever_its_wrapping(self):
        old = core.bullets("## Unreleased\n\n- One change\n  over two lines.\n- Another.\n\ntext\n")
        self.assertEqual(old, ["- One change over two lines.", "- Another."])
        now = core.bullets("- A new one.\n- One change over\n  two lines.\n- The original's.\n")
        self.assertEqual(core.fresh(now, old, ["- The original's."]), ["- A new one."])

    def test_our_pull_requests_are_named_oldest_first_and_the_originals_are_not(self):
        log = ("Merge pull request #9 from ghostlane-project/p6/b\n\nThe second\n\nMore.\n\0"
               "\nMerge pull request #481 from aimalygin/claude/sync\n\nMove to a new Xray\n\0"
               "\nMerge p6/x into p6/y\n\0"
               "\nMerge pull request #7 from ghostlane-project/p6/a\n\nThe first\n\0\n")
        self.assertEqual(core.pulls(log), ["- The first (#7)", "- The second (#9)"])

    def test_commit_subjects_stand_in_oldest_first_without_the_asides(self):
        log = "docs: a word\nxhttp: the second\ntest(olc): more\ndns: the first\n"
        self.assertEqual(core.commits(log), ["- dns: the first", "- xhttp: the second"])
        self.assertEqual(core.commits("c\nb\na\n", most=2), ["- a", "- b", "- and 1 more"])

    def test_a_page_has_no_empty_part(self):
        text = core.page("1.0.560", "2 January 2027", "1.0.558", [], ["- A change (#40)"], "1 January 2027")
        self.assertIn("compare/1.0.558...1.0.560", text)
        self.assertIn("### Pull requests\n\n- A change (#40)", text)
        self.assertNotIn("What changed", text)


if __name__ == "__main__":
    unittest.main()
