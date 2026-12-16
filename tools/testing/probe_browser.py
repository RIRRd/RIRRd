#!/usr/bin/env python3
"""Exercise Chromium's DevTools pipe once, without a registry or navigation."""
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from check_dashboard import Browser


def version(executable):
    # Probe only after startup so the first command is still Target.createTarget.
    if executable:
        try:
            result = subprocess.run([executable, '--version'], stdout=subprocess.PIPE,
                                    stderr=subprocess.DEVNULL, timeout=4, check=True)
            match = re.match(rb'(?:Chromium|Google Chrome(?: for Testing)?) [0-9.]{1,32}', result.stdout)
            if match:
                return match.group().decode('ascii')
        except (OSError, subprocess.SubprocessError):
            pass
    return 'unavailable'


def launch(profile, context):
    executable = shutil.which('chromium') or shutil.which('google-chrome')
    evidence = dict(context=context, phase='resolve', os=platform.system(),
                    arch=platform.machine(), cpus=os.cpu_count())
    try:
        system = platform.freedesktop_os_release()
        evidence.update(os=system['ID'], os_version=system.get('VERSION_ID'))
        evidence['shm_free_mib'] = shutil.disk_usage('/dev/shm').free // 2**20
    except OSError:
        pass  # Missing optional runner metadata must not suppress the launch.
    try:
        if not executable:
            raise FileNotFoundError('Chromium required')
        browser = Browser(executable, profile, startup=evidence, extra_args=[
            '--proxy-server=http://127.0.0.1:9', '--proxy-bypass-list=127.0.0.1;localhost'])
    except Exception as error:
        # The browser may log arbitrary URLs or arguments. Report structured
        # counters only, never raw DevTools messages, environment or stderr.
        failure = evidence.setdefault('failure', type(error).__name__)
        reason = 'timed out' if failure == 'timeout' else 'failed (' + failure + ')'
        raise RuntimeError(f"browser {reason}: {evidence['phase']}") from None
    finally:
        evidence['version'] = version(executable)
        print('browser-startup ' + json.dumps(evidence, sort_keys=True), flush=True)
    return browser


if __name__ == '__main__':
    with tempfile.TemporaryDirectory(prefix='rirrd-pipe-probe-') as scratch:
        launch(scratch, 'standalone').close()
