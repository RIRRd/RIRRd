"""Offline contracts for repository navigation. Included in the reporting suite."""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[2]


class Navigation(unittest.TestCase):
    def test_local_targets(self):
        # These pages use simple ATX headings and inline Markdown links.
        for name in ('README.md', 'CHANGELOG.md', 'docs/RUNBOOK.md'):
            page = ROOT / name
            links = re.findall(r'\]\(([^)]+)\)', page.read_text(encoding='utf-8'))
            self.assertTrue(links)
            for link in links:
                if link.startswith(('https://', 'http://')):
                    continue
                with self.subTest(page=name, link=link):
                    path, _, anchor = link.partition('#')
                    target = (page.parent / path).resolve() if path else page
                    self.assertTrue(target.is_relative_to(ROOT))
                    self.assertTrue(target.is_file())
                    if anchor:
                        headings = re.findall(r'^#+ (.+)$', target.read_text(encoding='utf-8'), re.M)
                        self.assertIn(anchor, [
                            re.sub(r'[^\w -]', '', title.lower()).replace(' ', '-')
                            for title in headings
                        ])

    def test_release_index(self):
        log = (ROOT / 'CHANGELOG.md').read_text(encoding='utf-8')
        for note in (ROOT / 'docs/releases').glob('v*.md'):
            with self.subTest(note=note.name):
                self.assertIn('](' + note.relative_to(ROOT).as_posix() + ')', log)

    def test_home_assets_and_workflow_badges(self):
        home = (ROOT / 'README.md').read_text(encoding='utf-8')
        for src in re.findall(r'<img\s+src="([^"]+)"', home):
            if not src.startswith('https://'):
                self.assertTrue((ROOT / src).is_file(), src)
        for workflow in re.findall(r'/actions/workflows/([^/]+)/badge.svg', home):
            self.assertTrue((ROOT / '.github/workflows' / workflow).is_file(), workflow)
