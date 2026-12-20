"""Verify release selection and checksum failure without network or package installs."""
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import tomllib
import unittest

ROOT=Path(__file__).resolve().parents[2]

@unittest.skipUnless(sys.platform.startswith('linux'), 'Linux release installer')
class Installer(unittest.TestCase):
    def run_installer(self,arch,format,manifest='valid',version=None,destination=None):
        selected=version or tomllib.loads((ROOT/'Cargo.toml').read_text())['package']['version']
        base,_,beta=selected.partition('-')
        deb_version=f'{base}.{beta}' if beta else base
        rpm_release=f'0.1.{beta}' if beta else '1'
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);bin_dir=root/'bin';bin_dir.mkdir()
            if destination is None:
                destination = str(root / 'out')
            output = root / destination
            archive=f'rust-irrd_{deb_version}-1_{"amd64" if arch=="x86_64" else "arm64"}.deb' if format=='deb' else f'rust-irrd-{base}-{rpm_release}.{arch}.rpm'
            content=b'isolated synthetic package';digest=hashlib.sha256(content).hexdigest()
            text=f'{digest}  ./{archive}\n'
            if manifest=='corrupt':text='0'*64+f'  ./{archive}\n'
            if manifest=='duplicate':text+=text
            if manifest=='wrong':text=f'{digest}  ./unrelated.deb\n'
            (root/'package').write_bytes(content);(root/'manifest').write_text(text)
            (bin_dir/'uname').write_text('#!/bin/sh\ncase "$1" in -s) echo Linux;; -m) echo '+arch+';; esac\n')
            (bin_dir/'curl').write_text('''#!/usr/bin/env python3
import os, pathlib, shutil, sys
args=sys.argv[1:];dest=pathlib.Path(args[args.index('--output')+1]);url=args[-1]
assert url.startswith('https://github.com/RIRRd/RIRRd/releases/download/v'+os.environ['INSTALL_VERSION']+'/')
shutil.copyfile(pathlib.Path(os.environ['INSTALL_FIXTURE'])/('manifest' if url.endswith('/SHA256SUMS') else 'package'),dest)
''')
            (bin_dir/'gh').write_text("""#!/usr/bin/env python3
import os,pathlib,sys
args=sys.argv[1:]
assert args[:2]==['attestation','verify']
assert args[args.index('--repo')+1]=='RIRRd/RIRRd'
assert args[args.index('--source-ref')+1]=='refs/tags/v'+os.environ['INSTALL_VERSION']
assert args[args.index('--signer-workflow')+1]=='RIRRd/RIRRd/.github/workflows/beta-release.yml'
assert '--deny-self-hosted-runners' in args
assert pathlib.Path(args[args.index('--bundle')+1]).name=='provenance.sigstore.json'
name=pathlib.Path(args[2]).name
state=pathlib.Path(os.environ['INSTALL_FIXTURE'])/'verified'
with state.open('a') as stream:print(name,file=stream)
if os.environ['PROOF_FAILURE']=='bad-manifest-proof' and name=='SHA256SUMS':sys.exit(1)
if os.environ['PROOF_FAILURE']=='bad-archive-proof' and name!='SHA256SUMS':sys.exit(1)
""")
            for path in bin_dir.iterdir():path.chmod(0o755)
            env={**os.environ,'PATH':str(bin_dir)+os.pathsep+os.environ['PATH'],'INSTALL_FIXTURE':str(root),'INSTALL_VERSION':selected,'PROOF_FAILURE':manifest}
            command=['bash',str(ROOT/'tools/install.sh'),'--format',format,'--download-only',destination]
            if version:command+=['--version',version]
            result=subprocess.run(command,cwd=root,env=env,text=True,capture_output=True,timeout=10)
            if manifest=='valid' and arch in ['x86_64','aarch64']:
                self.assertEqual(result.returncode,0,result.stderr)
                self.assertEqual((output/archive).read_bytes(),content)
                self.assertEqual((output/archive).stat().st_mode&0o777,0o644)
                if selected not in {f'0.1.0-beta.{n}' for n in range(1,6)}:
                    self.assertEqual((root/'verified').read_text().splitlines(),['SHA256SUMS',archive])
                    self.assertTrue((output/'provenance.sigstore.json').is_file())
                else:
                    self.assertFalse((root/'verified').exists())
                again=subprocess.run(command,cwd=root,env=env,text=True,capture_output=True,timeout=10)
                self.assertNotEqual(again.returncode,0)
            else:
                self.assertNotEqual(result.returncode,0)
                self.assertFalse(output.exists())
    def test_debian_x86(self):self.run_installer('x86_64','deb')
    def test_debian_arm(self):self.run_installer('aarch64','deb')
    def test_rpm_x86(self):self.run_installer('x86_64','rpm')
    def test_rpm_arm(self):self.run_installer('aarch64','rpm')
    def test_current_and_previous_signed_packages(self):
        for version in ('0.1.0','0.1.0-beta.6'):
            for arch in ('x86_64','aarch64'):
                for package in ('deb','rpm'):
                    with self.subTest(version=version,arch=arch,package=package):
                        self.run_installer(arch,package,version=version)

    def test_malformed_versions_are_rejected(self):
        for version in ('0.1.0-beta.06','0.1.0-beta.0','0.1.0-rc.1','0.1.0/../beta','0.1.0+local','01.1.0'):
            with self.subTest(version=version):
                result = subprocess.run(['/bin/bash', str(ROOT/'tools/install.sh'), '--version', version],
                                        env={'PATH': '/nonexistent'}, text=True, capture_output=True, timeout=5)
                self.assertNotEqual(result.returncode,0)
                self.assertIn('Select an explicit',result.stderr)

    def test_download_only_rejects_missing_directory_before_external_commands(self):
        for args in ([], [''], [' \t'], ['--format'], ['-h'], ['--download-only', 'out'],
                     ['out', '--download-only', '']):
            with self.subTest(args=args):
                result = subprocess.run(
                    ['/bin/bash', str(ROOT / 'tools/install.sh'), '--download-only', *args],
                    env={'PATH': '/nonexistent'}, text=True, capture_output=True, timeout=5,
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('Expected a directory' if args else 'Missing option value', result.stderr)

    def test_download_only_relative_directories(self):
        for destination in ('verified packages/linux', './-packages'):
            with self.subTest(destination=destination):
                self.run_installer('x86_64', 'deb', destination=destination)

    def test_explicit_older_release(self):self.run_installer('x86_64','deb',version='0.1.0-beta.2')
    def test_checksum_mismatch(self):self.run_installer('x86_64','deb','corrupt')
    def test_duplicate_manifest(self):self.run_installer('x86_64','deb','duplicate')
    def test_missing_package_in_manifest(self):self.run_installer('x86_64','deb','wrong')
    def test_unsupported_architecture(self):self.run_installer('riscv64','deb')

    def test_bad_proof(self):
        for asset in ['bad-archive-proof','bad-manifest-proof']:
            self.run_installer('x86_64','deb',asset)

    def test_release_instructions_stop_before_unverified_code(self):
        version = tomllib.loads((ROOT / 'Cargo.toml').read_text())['package']['version']
        notes = (ROOT / 'docs/releases' / f'v{version}.md').read_text()
        commands = notes.split('~~~sh\n', 1)[1].split('\n~~~', 1)[0]
        for failure in ('installer', 'bundle', 'proof', 'none'):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as tmp:
                work = Path(tmp)
                # No network or actual installer execution. The bash stub records
                # whether the documented commands would have run the installer.
                stubs = {
                    'curl': '''case "$*" in
    */install.sh) [ "$FAIL" != installer ] ;;
    */provenance.sigstore.json) [ "$FAIL" != bundle ] ;;
    *) exit 1 ;;
esac''',
                    'gh': '''[ "$FAIL" != proof ] &&
[ "$1 $2 $3" = "attestation verify install.sh" ] &&
printf '%s' "$*" > verified''',
                    'bash': 'printf "%s" "$*" > invoked',
                }
                for name, body in stubs.items():
                    stub = work / name
                    stub.write_text('#!/bin/sh\n' + body + '\n')
                    stub.chmod(0o700)
                result = subprocess.run(
                    ['/bin/bash', '-c', commands], cwd=work,
                    env={'PATH': tmp, 'FAIL': failure}, timeout=5,
                    capture_output=True, text=True,
                )
                self.assertEqual(result.returncode == 0, failure == 'none', result.stderr)
                self.assertEqual((work / 'invoked').exists(), failure == 'none')
                if failure == 'none':
                    proof = (work / 'verified').read_text()
                    for flag in ('--hostname github.com', '--repo RIRRd/RIRRd',
                                 '--signer-workflow RIRRd/RIRRd/.github/workflows/beta-release.yml',
                                 '--deny-self-hosted-runners', f'--source-ref refs/tags/v{version}'):
                        self.assertIn(flag, proof)
                    self.assertEqual((work / 'invoked').read_text(),
                                     f'install.sh --version {version} --download-only packages')
