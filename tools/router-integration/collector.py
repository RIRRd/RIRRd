#!/usr/bin/env python3
"""Receive synthetic IPv4 and IPv6 routes from BIRD inside a network-none lab."""
import json
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import time
import urllib.request

if {name for _,name in socket.if_nameindex()} != {'lo'}:
    raise SystemExit('This test requires an isolated, loopback-only network namespace')


def wait_for(path,accept,children,timeout=30):
    end=time.monotonic()+timeout
    while time.monotonic()<end:
        if any(proc.poll() is not None for proc in children):
            raise RuntimeError('Lab process stopped unexpectedly')
        try:
            with urllib.request.urlopen('http://127.0.0.1:19180/v1/'+path,timeout=2) as response:
                value=json.load(response)
                if accept(value):return value
        except OSError:
            pass
        time.sleep(.1)
    raise TimeoutError('No matching collector response for '+path)


def stop(proc):
    proc.terminate()
    try:proc.wait(timeout=8)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
        raise


def main():
    with tempfile.TemporaryDirectory(prefix='observations-') as directory:
        work=Path(directory)
        cfg=work/'registry.toml'
        cfg.write_text(f'''database = "lab.redb"
sources = ["EXAMPLE"]
listen = "127.0.0.1:19143"
http_listen = "127.0.0.1:19180"
worker_threads = 1
database_cache_mib = 8
max_connections = 8
io_timeout_seconds = 5
max_snapshot_bytes = 65536
[rpki]
export = "{work}/roas.json"
[bgp]
listen = ["127.0.0.1:19179"]
router_id = "192.0.2.1"
local_as = 64498
max_prefixes = 32
max_rib_mib = 16
[[bgp.neighbors]]
name = "bird"
address = "127.0.0.2"
remote_as = 64496
''')
        (work/'roas.json').write_text(json.dumps({'metadata':{'generated':int(time.time())},
            'roas':[{'asn':64496,'prefix':'192.0.2.0/24','maxLength':24,'ta':'test'},
                    {'asn':64497,'prefix':'2001:db8::/32','maxLength':48,'ta':'test'}]}))
        bird_config=work/'bird.conf'
        # No kernel protocol, no external interface, no import or forwarding.
        bird_config.write_text('''log stderr all;
router id 192.0.2.2;
protocol device {}
protocol static fixture4 { ipv4; route 192.0.2.0/24 blackhole; }
protocol static fixture6 { ipv6; route 2001:db8:1::/48 blackhole; }
protocol bgp registry {
    local 127.0.0.2 port 19178 as 64496;
    neighbor 127.0.0.1 port 19179 as 64498;
    multihop 2;
    connect delay time 1;
    connect retry time 2;
    ipv4 { import none; export all; };
    ipv6 { import none; export all; next hop address 2001:db8::2; };
}
''')
        fixture=work/'fixture.rpsl'
        fixture.write_text('route: 192.0.2.0/24\norigin: AS64496\nsource: EXAMPLE\n')
        subprocess.run(['/registry','--config',cfg,'import','snapshot','--source',
            'EXAMPLE','--file',fixture],cwd=work,check=True)
        daemon=subprocess.Popen(['/registry','--config',cfg,'server'],cwd=work)
        try:
            wait_for('bgp/status',lambda s:s['sessions'][0]['state']=='idle',[daemon])
            bird=subprocess.Popen([shutil.which('bird'),'-f','-c',bird_config,
                '-s',work/'bird.ctl','-P',work/'bird.pid'],cwd=work)
            try:
                state=wait_for('bgp/status',lambda s:s['sessions'][0]['prefixes']==2,[daemon,bird])
                assert state['sessions'][0]['state']=='established'
                reply=wait_for('bgp/routes?asn=64496',lambda r:r['total']==2 and r['rpki_available'],[daemon,bird])
                assert {r['prefix']:r['rpki_status'] for r in reply['routes']}=={
                    '192.0.2.0/24':'valid','2001:db8:1::/48':'invalid'},reply
            finally:stop(bird)
            wait_for('bgp/routes?asn=64496',lambda r:r['total']==0,[daemon])
            print('BIRD lab passed with two address families, opposite ROV results and session cleanup')
        finally:stop(daemon)


if __name__=='__main__':main()
