#!/usr/bin/env python3
"""Measure one Linux benchmark child, without inheriting the parent's RSS floor."""
import json
import os
from pathlib import Path
import resource
import subprocess
import sys
import time

started = time.monotonic()
binary = Path(sys.argv[1]).resolve()
child = subprocess.Popen(sys.argv[1:], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
peak = 0
while child.poll() is None:
    try:
        if Path(os.readlink(f"/proc/{child.pid}/exe")) == binary:
            for line in Path(f"/proc/{child.pid}/status").read_text().splitlines():
                if line.startswith(("VmHWM:", "VmRSS:")):
                    peak = max(peak, int(line.split()[1]))
    except (FileNotFoundError, ProcessLookupError):
        pass
    time.sleep(.01)
out, err = child.communicate()
if child.returncode:
    raise SystemExit(err)
value = json.loads(out)
usage = resource.getrusage(resource.RUSAGE_CHILDREN)
value.update(wall_seconds=time.monotonic()-started, user_seconds=usage.ru_utime,
             system_seconds=usage.ru_stime, peak_rss_kib=peak,
             rusage_peak_rss_kib=usage.ru_maxrss)
print(json.dumps(value, sort_keys=True))
