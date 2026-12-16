"""A failed browser startup must terminate its process and preserve diagnostics."""
import os
from pathlib import Path
import sys
import tempfile
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from check_dashboard import Browser

@unittest.skipUnless(sys.platform.startswith('linux'),'POSIX browser process groups')
class BrowserStartup(unittest.TestCase):
    def check_failure(self,malformed):
        with tempfile.TemporaryDirectory()as temp:
            root=Path(temp);pid_file=root/'pid';executable=root/'fixture'
            executable.write_text('#!/usr/bin/env python3\nimport os,time\nfrom pathlib import Path\nPath('+repr(str(pid_file))+').write_text(str(os.getpid()))\nos.write(2,b"synthetic startup diagnostic\\n")\n'+('os.write(4,b"malformed\\0")\n' if malformed else '')+'while True:time.sleep(1)\n')
            executable.chmod(0o755)
            with self.assertRaises(RuntimeError)as raised:
                Browser(str(executable),str(root/'profile'),startup_timeout=1)
            self.assertIn('synthetic startup diagnostic',str(raised.exception))
            if not malformed:self.assertIn('browser timed out: Target.createTarget',str(raised.exception))
            pid=int(pid_file.read_text())
            with self.assertRaises(ProcessLookupError):os.kill(pid,0)
    def test_timeout_cleans_up_browser(self):self.check_failure(False)
    def test_bad_devtools_output_cleans_up_browser(self):self.check_failure(True)


class NavigationWait(unittest.TestCase):
    def test_retries_lost_context_within_one_deadline(self):
        from unittest.mock import Mock, patch
        browser = object.__new__(Browser)
        lost = RuntimeError({'code': -32000, 'message': 'Inspected target navigated or closed'})
        browser.js = Mock(side_effect=[lost, True])
        with patch('check_dashboard.time.monotonic', side_effect=[0, 0, 3]):
            browser.wait('document.readyState==="complete"')
        self.assertEqual(browser.js.call_count, 2)
        self.assertIn('Date.now()+7000;', browser.js.call_args.args[0])
        browser.js = Mock(side_effect=lost)
        with patch('check_dashboard.time.monotonic', side_effect=[0, 0, 11]):
            with self.assertRaisesRegex(RuntimeError, 'timed out'):
                browser.wait('false')
        self.assertEqual(browser.js.call_count, 1)

    def test_does_not_retry_page_or_protocol_errors(self):
        from unittest.mock import Mock
        browser = object.__new__(Browser)
        for detail in ['script failed', {'code': -32000, 'message': 'unknown'},
                       {'message': 'Inspected target navigated or closed'}]:
            browser.js = Mock(side_effect=RuntimeError(detail))
            with self.assertRaises(RuntimeError):
                browser.wait('false')
            self.assertEqual(browser.js.call_count, 1)


@unittest.skipUnless(sys.platform.startswith('linux'), 'POSIX browser process groups')
class PipeEvidence(unittest.TestCase):
    def fixture(self, mode):
        import contextlib
        import functools
        import io
        import json
        from unittest.mock import patch
        from probe_browser import launch

        with tempfile.TemporaryDirectory() as tmp:
            executable = Path(tmp)/'browser'
            executable.write_text('#!/usr/bin/env python3\nmode=' + repr(mode) + '\n' + r'''
import json, os, sys, time
if '--version' in sys.argv:
    print("Chromium 123.4.5.6 private-value")
    sys.exit()
os.write(2, b'private-value')
if mode == 'silent':
    time.sleep(20)
if mode == 'closed':
    os.read(3, 4096)
    sys.exit(7)
for index in range(1, 6):
    request = json.loads(os.read(3, 4096).rstrip(b'\0'))
    if index == 1:
        assert request['method'] == 'Target.createTarget' and request['params'] == {'url':'about:blank'}
    if index == 2 and mode == 'malformed':
        os.write(4, b'private-value\0')
        time.sleep(20)
    answer = {'id': index, 'result': {'targetId':'private-value', 'sessionId':'private-value'}}
    os.write(4, json.dumps(answer).encode()+b'\0')
time.sleep(20)
''')
            executable.chmod(0o755)
            log = io.StringIO()
            with patch('probe_browser.shutil.which', return_value=str(executable)), \
                    patch('probe_browser.Browser', functools.partial(Browser, startup_timeout=1)), \
                    contextlib.redirect_stdout(log):
                if mode == 'ready':
                    launch(tmp, 'console').close()
                else:
                    with self.assertRaises(RuntimeError) as failure:
                        launch(tmp, 'standalone')
                    self.assertNotIn('private-value', str(failure.exception))
            self.assertNotIn('private-value', log.getvalue())
            self.assertNotIn(tmp, log.getvalue())
            event = json.loads(log.getvalue().removeprefix('browser-startup '))
            self.assertEqual(event['version'], 'Chromium 123.4.5.6')
            self.assertTrue(event['spawned'])
            return event

    def test_ready_pipe(self):
        event = self.fixture('ready')
        self.assertEqual((event['phase'], event['requests'], event['frames']), ('ready', 5, 5))
        self.assertIsNotNone(event['first_byte_ms'])
        self.assertIsNone(event['exit_code'])

    def test_first_target_timeout_is_distinct_from_closed_pipe(self):
        stalled = self.fixture('silent')
        self.assertEqual((stalled['phase'], stalled['failure']), ('Target.createTarget', 'timeout'))
        self.assertEqual((stalled['requests'], stalled['bytes_read'], stalled['eof']), (1, 0, False))
        self.assertIsNone(stalled['first_byte_ms'])
        closed = self.fixture('closed')
        self.assertTrue(closed['eof'])
        self.assertEqual(closed['bytes_read'], 0)

    def test_partial_startup_does_not_serialize_payloads(self):
        event = self.fixture('malformed')
        self.assertEqual(event['phase'], 'Target.attachToTarget')
        self.assertEqual(event['failure'], 'JSONDecodeError')
        self.assertEqual(event['completed'], ['Target.createTarget'])
