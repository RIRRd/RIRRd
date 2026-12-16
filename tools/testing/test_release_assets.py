"""Catch server filename normalization before advertising usable release downloads."""
import importlib.util
from pathlib import Path
import unittest
spec=importlib.util.spec_from_file_location('release_assets',Path(__file__).resolve().parents[1]/'release/check-assets.py')
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
class ReleaseAssets(unittest.TestCase):
    def test_server_name_normalization_is_detected(self):
        manifest='a'*64+'  ./rust-irrd_0.1.0~beta.2-1_amd64.deb\n'
        with self.assertRaises(ValueError):module.verify(manifest,{'assets':[{'name':'rust-irrd_0.1.0.beta.2-1_amd64.deb','digest':'sha256:'+'a'*64}]})
    def test_checksum_mismatch_or_missing_asset_is_detected(self):
        for assets in [[],[{'name':'package.deb','digest':'sha256:'+'b'*64}]]:
            with self.assertRaises(ValueError):module.verify('a'*64+'  ./package.deb\n',{'assets':assets})
    def test_safe_names_and_server_digests_match(self):
        self.assertEqual(module.verify('a'*64+'  ./package.deb\n',{'assets':[{'name':'package.deb','digest':'sha256:'+'a'*64},{'name':'SHA256SUMS','digest':'sha256:'+'c'*64}]}),1)
    def test_signed_manifest_and_bundle_are_also_compared(self):
        from hashlib import sha256
        manifest='a'*64+'  ./package.deb\n'
        bundle=b'fixture'
        files=[{'name':'package.deb','digest':'sha256:'+'a'*64},
               {'name':'SHA256SUMS','digest':'sha256:'+sha256(manifest.encode()).hexdigest()},
               {'name':'provenance.sigstore.json','digest':'sha256:'+sha256(bundle).hexdigest()}]
        self.assertEqual(module.verify(manifest,{'assets':files},bundle),1)
        for changed in [files[:-1],files[1:],files[:1]+files[2:],files+files[:1]]:
            with self.assertRaises(ValueError):module.verify(manifest,{'assets':changed},bundle)
        with self.assertRaises(ValueError):module.verify(manifest,{'assets':files},b'tampered')
