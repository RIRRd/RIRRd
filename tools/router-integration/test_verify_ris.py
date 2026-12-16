"""Regression tests for the independent RIS history comparison."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


class VerifyRis(unittest.TestCase):
    def test_absent_categories_have_explicit_zero_counts_and_wrong_totals_fail(self):
        prefix = '192.0.2.0/24'
        path = [64497, 64496]
        row = dict(host='rrc00.ripe.net', id='test-1', timestamp=1750000000.0,
                   peer='192.0.2.2', peer_asn='64497', path=path, type='UPDATE',
                   announcements=[dict(prefixes=[prefix])], withdrawals=[])
        data = (json.dumps(dict(type='ris_message', data=row)) + '\n').encode()
        entry = dict(record=1, id=row['id'], timestamp=row['timestamp'], collector=row['host'],
                     peer=row['peer'], peer_asn=64497, action='announce', path=path, prefix=prefix,
                     origin=64496, adjacent_as=64497, listed_provider=None, rpki_status='not_found')
        report = dict(history=[entry], sha256=hashlib.sha256(data).hexdigest(), events=1,
                      peer_count=1, collectors=[row['host']], withdrawn=0, announced=1,
                      adjacency=dict(listed=0, not_listed=0, unknown=1), validation_generated=1)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root/'capture').write_bytes(data)
            (root/'publication').write_text(json.dumps(dict(roas=[], aspas=[])))
            verifier = Path(__file__).resolve().with_name('verify_ris.py')

            def check():
                (root/'report').write_text(json.dumps(report))
                return subprocess.run([sys.executable, '-B', verifier, 'capture', 'publication', 'report'],
                                      cwd=root, capture_output=True, text=True, timeout=10)

            good = check()
            self.assertEqual(good.returncode, 0, good.stderr)
            self.assertEqual(json.loads(good.stdout)['adjacency'], report['adjacency'])
            report['adjacency']['listed'] = 1
            bad = check()
            self.assertNotEqual(bad.returncode, 0)
            self.assertIn('change or adjacency totals', bad.stderr)


if __name__ == '__main__':
    unittest.main()
