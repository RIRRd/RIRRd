"""Keep release versions, the upgrade baseline and image pins consistent across files."""
from pathlib import Path
import re
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = sorted((ROOT / '.github/workflows').glob('*.yml'))


def read(name):
    return (ROOT / name).read_text(encoding='utf-8')


def one(pattern, text):
    found = set(re.findall(pattern, text, re.M))
    assert len(found) == 1, (pattern, found)
    return found.pop()


class ReleasePins(unittest.TestCase):
    def setUp(self):
        self.version = tomllib.loads(read('Cargo.toml'))['package']['version']
        self.packages = read('.github/workflows/native-packages.yml')
        self.driver = read('deploy/packages/rehearsal/run.py')

    def test_candidate_version_is_the_same_everywhere(self):
        locked = [package['version'] for package in tomllib.loads(read('Cargo.lock'))['package']
                  if package['name'] == 'rust-irrd']
        self.assertEqual(locked, [self.version])
        self.assertIn(f'version={self.version}', read('tools/install.sh').splitlines())
        self.assertGreater((ROOT / 'docs/releases' / f'v{self.version}.md').stat().st_size, 0)
        self.assertIn(f'## [{self.version}](docs/releases/v{self.version}.md)', read('CHANGELOG.md'))
        for name in ('tools/release/README.md', 'deploy/packages/README.md', 'docs/RELEASE_STATUS.md'):
            with self.subTest(name=name):
                self.assertIn(f'releases/v{self.version}.md', read(name))

    def test_upgrade_baseline_is_one_published_release(self):
        base = one(r'^BASE = "v([0-9.]+)"$', self.driver)
        self.assertNotEqual(base, self.version)
        self.assertEqual(one(r'^old=([0-9.]+)$', read('deploy/packages/rehearsal/guest.sh')), base)
        self.assertEqual(one(r'^\s+base=v([0-9.]+)$', self.packages), base)
        for text in (self.driver, self.packages):
            self.assertEqual(set(re.findall(r'rust-irrd_([0-9.]+)-1_', text)), {base})
            self.assertEqual(set(re.findall(r'rust-irrd-([0-9.]+)-1\.', text)), {base})
        commit = one(r'--source-digest ([0-9a-f]{40})$', self.packages)
        guide = read('deploy/packages/rehearsal/README.md')
        self.assertIn(f'`v{base}` and commit `{commit}`', guide)
        self.assertEqual(set(re.findall(r'v[0-9]+\.[0-9]+\.[0-9]+', guide)), {'v' + base})
        for name in ('MANIFEST', 'PROVENANCE'):
            self.assertRegex(self.driver, rf'(?m)^{name} = "[0-9a-f]{{64}}"$')

    def test_container_and_package_builds_share_image_digests(self):
        image = r'(\S+@sha256:[0-9a-f]{64})'
        container = read('Dockerfile')
        self.assertEqual(one(rf'^FROM {image} AS build$', container),
                         one(rf'^\s+FROM (\S*rust:\S+@sha256:[0-9a-f]{{64}})$', self.packages))
        self.assertIn(one(rf'^FROM {image}$', container) + ' \\', self.packages)
        self.assertEqual(len(re.findall(r'(?m)^FROM ', container)), 2)
        fedora = one(r'^FEDORA = "(\S+)"$', self.driver)
        self.assertEqual(set(re.findall(r'\S+/fedora:\S+', self.packages)), {fedora})
        guide = read('deploy/packages/rehearsal/README.md')
        for line in re.findall(r'(?m)^\s+FROM (debian:\S+|\S+/fedora:\S+)$', self.packages):
            self.assertRegex(line, r'@sha256:[0-9a-f]{64}$')
            self.assertIn('FROM ' + line, guide)

    def test_workflows_pin_actions_images_and_hosted_linux(self):
        for path in WORKFLOWS:
            text = path.read_text(encoding='utf-8')
            for action in re.findall(r'uses: (\S+)', text):
                with self.subTest(workflow=path.name, action=action):
                    self.assertRegex(action, r'^(\./\.github/workflows/[a-z-]+\.yml|[\w.-]+/[\w.-]+@[0-9a-f]{40})$')
            for image in re.findall(r'\S+@sha256:\S*', text):
                with self.subTest(workflow=path.name, image=image):
                    self.assertRegex(image, r'@sha256:[0-9a-f]{64}$')
            self.assertNotIn('ubuntu-latest', text, path.name)


if __name__ == '__main__':
    unittest.main()
