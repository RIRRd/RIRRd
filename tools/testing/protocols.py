#!/usr/bin/env python3
"""Independent black-box contracts against a private synthetic RIRRd process."""
import argparse
import concurrent.futures
import json
import os
from pathlib import Path
import socket
import struct
import time
import unittest
from urllib.parse import urlencode

from harness import Registry, payload
from results import Result, write


class Protocols(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.registry = Registry()
        try:
            cls.registry.start()
        except BaseException:
            cls.registry.close()
            raise

    @classmethod
    def tearDownClass(cls):
        cls.registry.close()

    def lookup(self, query, sources='EXAMPLE'):
        parameters = {'q':query}
        if sources is not None:
            parameters['sources'] = sources
        return self.registry.request('/v1/whois/?'+urlencode(parameters))

    def graphql(self, query):
        status, raw, _ = self.registry.request('/graphql/', 'POST', json.dumps({'query':query}), {'Content-Type':'application/json'})
        self.assertEqual(status, 200)
        return json.loads(raw)

    def test_passive_bgp_peer_origin_validation_and_withdrawal(self):
        self.assertEqual(self.registry.request('/v1/bgp/status')[0],404)
        registry=Registry()
        self.addCleanup(registry.close)
        with socket.socket() as reserve:
            reserve.bind(('127.0.0.1',0))
            port=reserve.getsockname()[1]
        feed=registry.root/'roas.json'
        feed.write_text(json.dumps({'metadata':{'generated':int(time.time())},
            'roas':[{'prefix':'192.0.2.0/24','maxLength':24,'asn':64496,'ta':'test'}],
            'aspas':[{'customer_asid':64496,'providers':[64497]}]}))
        registry.config.write_text(registry.config.read_text()+f'''
[rpki]
export={json.dumps(str(feed))}
[bgp]
listen=["127.0.0.1:{port}"]
local_as=64498
router_id="192.0.2.1"
max_prefixes=10
max_rib_mib=8
[[bgp.neighbors]]
name="lab"
address="127.0.0.1"
remote_as=64497
''')
        registry.start()
        self.assertTrue(json.loads(registry.request('/ui/meta.json')[1])['bgp'])
        self.assertEqual(registry.request('/v1/bgp/status',headers={'X-RIRRd-Client':'192.0.2.1'})[0],404)
        for bad in ('','asn=64496&prefix=192.0.2.0/24','asn=0','asn=10&limit=101','prefix=wrong'):
            self.assertEqual(registry.request('/v1/bgp/routes?'+bad)[0],400)
        def wait(query,expected):
            until=time.monotonic()+5
            while True:
                status,body,_=registry.request('/v1/bgp/'+query)
                if status==200 and expected(json.loads(body)):
                    return json.loads(body)
                if time.monotonic()>until:self.fail((query,status,body))
                time.sleep(.04)
        def pack(kind,data=b''):
            return b'\xff'*16+struct.pack('!HB',19+len(data),kind)+data
        def read(stream):
            header=stream.read(19)
            self.assertEqual(header[:16],b'\xff'*16)
            size,kind=struct.unpack('!HB',header[16:])
            self.assertTrue(19<=size<=4096)
            return kind,stream.read(size-19)
        def announce(origin):
            # ORIGIN, two-octet AS_SEQUENCE and NEXT_HOP for an IPv4 documentation prefix.
            attrs=bytes.fromhex('40010100 400206 0202')+struct.pack('!HH',64497,origin)+bytes.fromhex('400304 c0000202')
            return pack(2,struct.pack('!HH',0,len(attrs))+attrs+bytes.fromhex('18c00002'))
        wait('status',lambda s:s['sessions'][0]['state']=='idle')
        with socket.create_connection(('127.0.0.1',port),timeout=5) as peer,peer.makefile('rb') as stream:
            self.assertEqual(read(stream)[0],1)
            peer.sendall(pack(1,struct.pack('!BHH4sB',4,64497,90,socket.inet_aton('192.0.2.2'),0)))
            self.assertEqual(read(stream)[0],4)
            peer.sendall(pack(4)+announce(64496))
            row=wait('routes?asn=64496',lambda v:v['total']==1 and v['rpki_available'])['routes'][0]
            self.assertEqual((row['session'],row['origin'],row['prefix'],row['rpki_status']),('lab',64496,'192.0.2.0/24','valid'))
            self.assertEqual((row['adjacent_as'],row['listed_provider']),(64497,True))
            self.assertIn(b'rirrd_bgp_paths 1\n',registry.request('/metrics')[1])
            peer.sendall(announce(64499))
            changed=wait('routes?prefix=192.0.2.0%2F24',lambda v:v['routes'][0]['origin']==64499)
            self.assertEqual(changed['routes'][0]['rpki_status'],'invalid')
            self.assertIsNone(changed['routes'][0]['listed_provider'])
            peer.sendall(pack(2,bytes.fromhex('0004 18c00002 0000')))
            wait('routes?asn=64499',lambda v:v['total']==0)
            peer.sendall(announce(64496))
            wait('routes?asn=64496',lambda v:v['total']==1)
        wait('status',lambda s:s['sessions'][0]['state']=='idle')
        wait('routes?asn=64496',lambda v:v['total']==0)

    def test_rtr_individual_expiry_survives_damaged_publication(self):
        registry = Registry()
        try:
            with socket.socket() as reserved:
                reserved.bind(('127.0.0.1', 0))
                port = reserved.getsockname()[1]
            feed = registry.root/'router.json'
            registry.config.write_text(registry.config.read_text() +
                '\n[rpki]\nreload_seconds=1\nexport='+json.dumps(str(feed)) +
                '\nrtr_listen="127.0.0.1:'+str(port)+'"\n')
            started = int(time.time())
            feed.write_text(json.dumps({'metadata':{'generated':started}, 'roas':[
                {'asn':64496,'prefix':'192.0.2.0/24','ta':'test','maxLength':24,'expires':started+8},
                {'asn':64496,'prefix':'2001:db8::/32','ta':'test','maxLength':48}],
                'aspas':[{'customer_asid':64496,'providers':[64497]}]}))
            registry.start()
            def status():
                return json.loads(registry.request('/v1/rpki/status')[1])
            def transfer(version, prior=None):
                with socket.create_connection(('127.0.0.1',port),timeout=6) as client:
                    with client.makefile('rb') as stream:
                        if prior is None:
                            client.sendall(struct.pack('!BBHI',version,2,0,8))
                        else:
                            client.sendall(struct.pack('!BBHII',version,1,prior[0],12,prior[1]))
                        updates = []
                        session = None
                        while True:
                            v, kind, field, size = struct.unpack('!BBHI',stream.read(8))
                            self.assertEqual(v,version)
                            self.assertTrue(8 <= size <= 65535)
                            data = stream.read(size-8)
                            self.assertEqual(len(data),size-8)
                            if session is None:
                                self.assertEqual(kind,3)
                                session = field
                            elif kind == 7:
                                self.assertEqual(field,session)
                                self.assertEqual(len(data),4 if version==0 else 16)
                                return (session,struct.unpack('!I',data[:4])[0]), sorted(updates)
                            else:
                                self.assertIn(kind,(4,6,11))
                                updates.append((kind,data[0] if kind!=11 else None))
            deadline = time.monotonic()+6
            while not status()['available'] and time.monotonic()<deadline:
                time.sleep(.05)
            self.assertEqual(status()['vrps'],2)
            pages = json.loads(registry.request('/v1/rpki/roas?asn=64496')[1])
            self.assertEqual(pages['total'],2)
            sessions = {}
            for version in (0,1,2):
                sessions[version], updates = transfer(version)
                self.assertEqual(updates,[(4,1),(6,1)]+([(11,None)] if version==2 else []))
                self.assertEqual(transfer(version,sessions[version]),(sessions[version],[]))
            feed.write_text('{bad')
            deadline = time.monotonic()+12
            observed = status()
            while observed.get('vrps') != 1 and time.monotonic()<deadline:
                self.assertTrue(observed['available'],observed)
                time.sleep(.03)
                observed = status()
            self.assertTrue(observed['available'],observed)
            self.assertEqual(observed['vrps'],1)
            # Readers can select the prepared view just before the RTR task wakes.
            deadline = time.monotonic()+3
            for version, previous in sessions.items():
                serial, changes = transfer(version,previous)
                while (serial,changes) == (previous,[]) and time.monotonic()<deadline:
                    time.sleep(.03)
                    serial, changes = transfer(version,previous)
                self.assertEqual(serial,(previous[0],previous[1]+1))
                self.assertEqual(changes,[(4,0)])
            self.assertEqual(registry.request('/v1/rpki/roas?asn=64496&offset=1&revision='+pages['revision'])[0],409)
            self.assertEqual(json.loads(registry.request('/v1/rpki/roas?asn=64496')[1])['roas'][0]['prefix'],'2001:db8::/32')
        finally:
            registry.close()

    @unittest.skipUnless(hasattr(os, 'mkfifo'), 'Needs a POSIX FIFO to stall the disk reload')
    def test_consecutive_expiries_during_stalled_rpki_reload(self):
        registry = Registry()
        feed = registry.root/'slow.json'
        stalled = False
        try:
            registry.config.write_text(registry.config.read_text() +
                '\n[rpki]\nreload_seconds=1\nexpiry_coalesce_seconds=0\nexport='+json.dumps(str(feed))+'\n')
            start = int(time.time())
            rows = [dict(asn=64496, prefix=f'192.0.{n}.0/24', ta='test', maxLength=24,
                         expires=start+t) for n,t in enumerate((6,7,120))]
            feed.write_text(json.dumps({'metadata':{'generated':start},'roas':rows}))
            registry.start()
            def status():
                code, raw, _ = registry.request('/v1/rpki/status')
                self.assertEqual(code,200)
                return json.loads(raw)
            deadline = time.monotonic()+4
            while not status()['available'] and time.monotonic()<deadline:
                time.sleep(.03)
            self.assertEqual(status()['vrps'],3)
            # File::open waits for a writer. The loader will reject the FIFO
            # as soon as it opens, but rotation must progress while it waits.
            blocked = registry.root/'blocked'
            os.mkfifo(blocked)
            blocked.replace(feed)
            stalled = True
            seen = set()
            deadline = time.monotonic()+10
            while time.monotonic()<deadline:
                state = status()
                self.assertTrue(state['available'],state)
                seen.add(state['vrps'])
                if state['vrps']==1:
                    break
                time.sleep(.04)
            self.assertEqual(seen,{1,2,3})
        finally:
            if stalled:
                with_writer = os.open(feed, os.O_RDWR | os.O_NONBLOCK)
                feed.unlink()
                os.close(with_writer)
            registry.close()

    def test_rpki_index_matches_linear_coverage(self):
        """Use independent address arithmetic across directory spans and truncation."""
        import ipaddress
        import random

        rng = random.Random(6482)
        records = []
        queries = []
        for version, length in [(4, 24), (6, 48)]:
            network = ipaddress.IPv4Network if version == 4 else ipaddress.IPv6Network
            width = 32 if version == 4 else 128
            for index in range(800):
                net = network((rng.getrandbits(width), length), strict=False)
                origin = index + 64496
                records.append((net, origin, length + 1))
                if index % 50 == 0:
                    queries.extend([(net, origin), (net, 0),
                                    (network((int(net.network_address), length + 2)), origin)])
            queries.append((network((0, 0)), 64496))
        # The only valid authorization appears after the evidence limit.
        same = ipaddress.ip_network('192.0.2.0/24')
        records.extend((same, asn, 24) for asn in range(101))
        records.append((same, 4294967295, 24))
        queries.append((same, 4294967295))

        registry = Registry()
        self.addCleanup(registry.close)
        feed = registry.root / 'large.json'
        sidecar = registry.root / 'rpki.toml'
        sidecar.write_text('export = ' + json.dumps(str(feed)) + '\n')
        feed.write_text(json.dumps({
            'metadata': {'generated': int(time.time())},
            'roas': [dict(prefix=str(net), asn=asn, maxLength=limit, ta='lab')
                     for net, asn, limit in records],
        }))
        registry.start('--rpki-config', str(sidecar))
        deadline = time.monotonic() + 8
        while not json.loads(registry.request('/v1/rpki/status')[1])['available']:
            self.assertLess(time.monotonic(), deadline, 'RPKI export never became ready')
            time.sleep(.03)
        for net, origin in queries:
            with self.subTest(prefix=str(net), origin=origin):
                covering = [(asn, limit) for prefix, asn, limit in records
                            if net.version == prefix.version and net.subnet_of(prefix)]
                limits = [limit for asn, limit in covering if asn and asn == origin]
                if not covering:
                    expected = ('not_found', 'no_covering_roa')
                elif not limits:
                    expected = ('invalid', 'invalid_asn')
                elif max(limits) < net.prefixlen:
                    expected = ('invalid', 'invalid_length')
                else:
                    expected = ('valid', 'authorized')
                params = urlencode(dict(prefix=str(net), asn=origin))
                code, body, _ = registry.request('/v1/rpki/validate?' + params)
                self.assertEqual(code, 200)
                result = json.loads(body)
                self.assertEqual((result['status'], result['reason']), expected)
                self.assertEqual(result['covering_count'], len(covering))
                self.assertEqual(len(result['covering']), min(100, len(covering)))
                self.assertEqual(result['truncated'], len(covering) > 100)

    def test_rpki_offline_and_atomic_reload(self):
        registry = Registry()
        try:
            feed = registry.root/'validated.json'
            sidecar = registry.root/'rpki.toml'
            sidecar.write_text('export = '+json.dumps(str(feed))+'\nreload_seconds = 1\nmax_age_seconds = 7200\n')
            def publish(asn, built, **health):
                candidate = registry.root/'next.json'
                candidate.write_text(json.dumps({
                    **health, 'metadata':{'generated':built},
                    'roas':[{'prefix':'192.0.2.0/24','maxLength':24,'asn':asn,'ta':'test','expires':built+3600}],
                    'aspas':[{'customer_asid':64496,'providers':[64497]}]}))
                os.replace(candidate,feed)
            def origin():
                status, body, _ = registry.request('/v1/rpki/validate?prefix=192.0.2.0%2F24&asn=64496')
                return json.loads(body)['status'] if status==200 else status
            def wait_for(expected):
                deadline = time.monotonic()+8
                while time.monotonic()<deadline:
                    if origin()==expected:
                        return
                    time.sleep(.05)
                self.fail('Expected '+str(expected)+' but received '+str(origin()))
            initial=int(time.time())
            publish(64496, initial)
            args=['--rpki-config',str(sidecar)]
            outcome=registry.cli(*args,'rpki','validate','192.0.2.0/24','64496')
            self.assertEqual(json.loads(outcome.stdout)['status'],'valid')
            registry.start(*args)
            wait_for('valid')
            metrics = registry.request('/metrics')[1]
            self.assertIn(b'rirrd_rpki_available 1\n', metrics)
            self.assertIn(b'rirrd_rpki_vrps 1\n', metrics)
            self.assertIn(b'rirrd_rpki_aspas 1\n', metrics)
            for name in ('unsynced', 'synced', 'total'):
                self.assertNotIn(f'rirrd_rpki_{name}_repositories'.encode(), metrics)
            status = json.loads(registry.request('/v1/rpki/status')[1])
            self.assertEqual(status['valid_until'], initial+3600)
            self.assertEqual(status['max_age_until'], initial+7200)
            self.assertIn(f'rirrd_rpki_next_expiry_timestamp_seconds {initial+3600}\n'.encode(), metrics)
            self.assertIn(f'rirrd_rpki_max_age_timestamp_seconds {initial+7200}\n'.encode(), metrics)
            self.assertEqual(json.loads(registry.request('/v1/rpki/aspa?asn=64496')[1])['providers'],[64497])
            self.assertEqual(registry.request('/v1/rpki/validate?prefix=bad&asn=64496')[0],400)
            publish(64497,initial-1)
            time.sleep(1.3)
            self.assertEqual(origin(),'valid')
            feed.write_text('{broken')
            time.sleep(1.3)
            self.assertEqual(origin(),'valid')
            publish(64497, initial+1, rirrd_unsynced_repositories=1,
                    rirrd_repository_health={'total':12, 'synced':11, 'omitted':0, 'failures':[
                        {'host':'rpki.example.org', 'method':'rsync', 'category':'dns'}]})
            wait_for('invalid')
            metrics = registry.request('/metrics')[1]
            for name, value in [('synced',11), ('total',12), ('unsynced',1)]:
                self.assertIn(f'rirrd_rpki_{name}_repositories {value}\n'.encode(), metrics)
            self.assertEqual(json.loads(registry.request('/v1/rpki/status')[1])['generated'],initial+1)
        finally:
            registry.close()

    def test_filtered_ripe_extensions_sync_cli_rollback_and_restart(self):
        registry = Registry()
        try:
            registry.config.write_text(registry.config.read_text().replace(
                'sources = ["EXAMPLE", "SECOND"]', 'sources = ["EXAMPLE", "SECOND", "RIPE"]'))
            fixture = registry.root / 'ripe.rpsl'
            fixture.write_text('aut-num: AS64496\nsource: RIPE\n')
            registry.cli('import', 'snapshot', '--source', 'RIPE', '--file', str(fixture))
            with socket.socket() as peer:
                peer.bind(('127.0.0.1', 0))
                peer.listen(1)
                peer.settimeout(10)
                endpoint = '127.0.0.1:' + str(peer.getsockname()[1])
                registry.config.write_text(registry.config.read_text() +
                    '\n[nrtm3_sync.RIPE]\nendpoint = "' + endpoint +
                    '"\ninterval_seconds = 3600\nobject_class_filter = ["aut-num", "route"]\n')

                def reply(wire, start):
                    with peer.accept()[0] as connection:
                        connection.settimeout(5)
                        request = b''
                        while not request.endswith(b'\n') and len(request) < 256:
                            part = connection.recv(256)
                            if not part:
                                break
                            request += part
                        self.assertEqual(request, f'-g RIPE:3:{start}-{start + 2}\n'.encode())
                        connection.sendall(wire.encode())

                template = ('%START Version: 3 RIPE {start}-{end}\n\n'
                    'ADD {start}\n\npoem: POEM-TEST\nsource: RIPE\n\n'
                    'ADD {middle}\n\npoetic-form: FORM-TEST\nsource: RIPE\n\n'
                    'ADD {end}\n\nroute: {prefix}\norigin: AS64496\nsource: RIPE\n\n%END {trailer}\n')
                with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                    for start, prefix, trailer in [(10, '192.0.2.0/25', 'RIPE'), (13, '198.51.100.0/24', 'OTHER')]:
                        pending = pool.submit(reply, template.format(start=start, middle=start + 1,
                            end=start + 2, prefix=prefix, trailer=trailer), start)
                        args = ['source', 'sync-nrtm3', '--source', 'RIPE', '--endpoint', endpoint,
                            '--end-serial', str(start + 2)]
                        if start == 10:
                            args += ['--base-serial', '9']
                        result = registry.cli(*args, success=start == 10)
                        pending.result(timeout=10)
                        self.assertEqual(result.returncode == 0, start == 10)
                        self.assertEqual(json.loads(registry.cli('source', 'status', '--source', 'RIPE').stdout)['serial'], 12)
            counts = json.loads(registry.cli('database', 'count', '--by-class').stdout)
            self.assertEqual(counts['class_counts']['RIPE'], {'aut-num': 1, 'route': 1})
            registry.cli('database', 'verify')
            for _ in range(2):
                registry.start()
                status, answer, _ = registry.request('/v1/whois/?sources=RIPE&q=%21gAS64496')
                self.assertEqual(status, 200)
                self.assertEqual(answer.strip(), b'192.0.2.0/25')
                wire = registry.wire(b'!!\n!sRIPE\n!gAS64496\n!q\n')
                self.assertTrue(wire.startswith(b'C\n'))
                self.assertEqual(payload(wire[2:]).strip(), b'192.0.2.0/25')
                registry.stop()
        finally:
            registry.close()

    @unittest.skipIf(os.name == "nt", "This check exercises POSIX SIGTERM; Windows terminate force-stops a process")
    def test_shutdown_during_online_repack_keeps_the_original_verifiable(self):
        registry = Registry()
        try:
            registry.config.write_text(registry.config.read_text().replace('max_snapshot_bytes = 262144', 'max_snapshot_bytes = 16777216'))
            fixture = registry.root / 'large.rpsl'
            fixture.write_text(''.join('aut-num: AS' + str(65000 + n) + '\ndescr: ' + 'x' * 4096 + '\nsource: EXAMPLE\n\n' for n in range(1000)))
            registry.cli('import', 'snapshot', '--source', 'EXAMPLE', '--file', str(fixture))
            baseline = json.loads(registry.cli('database', 'count', '--by-class').stdout)
            packed = registry.root / 'interrupted.redb'
            registry.start('--repack-to', str(packed), '--repack-cache-mib', '8')
            child = registry.child
            registry.stop()
            self.assertEqual(child.returncode, 0, 'Maintenance shutdown must close database handles cleanly')
            self.assertEqual(json.loads(registry.cli('database', 'verify').stdout)['objects'], baseline['objects'])
            self.assertEqual(json.loads(registry.cli('database', 'count', '--by-class').stdout), baseline)
            if packed.exists():
                candidate = registry.root / 'candidate.toml'
                candidate.write_text(registry.config.read_text().replace('"registry.redb"', '"interrupted.redb"'))
                self.assertEqual(json.loads(registry.cli('database', 'verify', config=candidate).stdout)['objects'], baseline['objects'])
        finally:
            registry.close()

    def test_server_repack_publishes_a_verified_inactive_copy_and_keeps_serving(self):
        registry = Registry()
        try:
            baseline = json.loads(registry.cli('database', 'count', '--by-class').stdout)
            packed = registry.root / 'online.redb'
            registry.start('--repack-to', str(packed), '--repack-cache-mib', '8')
            deadline = time.monotonic() + 15
            while not packed.exists() and time.monotonic() < deadline:
                self.assertIn(b'192.0.2.0/24', payload(registry.wire(b'!gAS64496\n')))
                time.sleep(.01)
            self.assertTrue(packed.is_file())
            self.assertIn(b'192.0.2.0/24', payload(registry.wire(b'!gAS64496\n')))
            self.assertEqual(registry.request('/v1/whois/?q=%216AS64496')[0], 200)
            candidate = registry.root / 'candidate.toml'
            candidate.write_text(registry.config.read_text().replace('"registry.redb"', '"online.redb"'))
            self.assertEqual(json.loads(registry.cli('database', 'count', '--by-class', config=candidate).stdout), baseline)
            self.assertEqual(json.loads(registry.cli('database', 'verify', config=candidate).stdout)['objects'], baseline['objects'])
            registry.stop()
            self.assertEqual(json.loads(registry.cli('database', 'count', '--by-class').stdout), baseline)
            self.assertNotEqual(registry.cli('server', '--repack-to', str(packed), success=False).returncode, 0)
            self.assertNotEqual(registry.cli('server', '--repack-cache-mib', '8', success=False).returncode, 0)
        finally:
            registry.close()

    def test_offline_repack_retains_class_counts_and_public_queries(self):
        registry = Registry()
        try:
            before = json.loads(registry.cli('database', 'count', '--by-class').stdout)
            self.assertFalse(before['integrity_verified'])
            self.assertEqual(sum(sum(classes.values()) for classes in before['class_counts'].values()), before['objects'])
            plain = json.loads(registry.cli('database', 'count').stdout)
            self.assertEqual(set(plain), {'objects', 'integrity_verified'})
            packed = registry.root / 'packed.redb'
            result = json.loads(registry.cli('database', 'repack', '--file', str(packed)).stdout)
            self.assertEqual(result['objects'], before['objects'])
            self.assertEqual(len(result['logical_sha256']), 64)
            self.assertNotEqual(registry.cli('database', 'repack', '--file', str(packed), success=False).returncode, 0)
            registry.config.write_text(registry.config.read_text().replace('"registry.redb"', '"packed.redb"'))
            self.assertEqual(json.loads(registry.cli('database', 'count', '--by-class').stdout), before)
            registry.start()
            self.assertIn(b'192.0.2.0/24', payload(registry.wire(b'!gAS64496\n')))
            status, raw, _ = registry.request('/v1/whois/?q=%216AS64496')
            self.assertEqual(status, 200)
            self.assertIn(b'2001:db8:100::/48', raw)
        finally:
            registry.close()

    def test_tcp_utf8_length_is_bytes(self):
        raw = self.registry.wire(b'!!\n!sSECOND\n!maut-num,AS64496\n!q\n')
        self.assertTrue(raw.startswith(b'C\n'))
        self.assertIn('café'.encode(), payload(raw[2:]))

    def test_tcp_sessions_keep_source_selection_private(self):
        raw = self.registry.wire(b'!!\n!sSECOND\n!maut-num,AS64496\n!q\n')
        self.assertIn(b'SECONDARY', payload(raw[2:]))
        self.assertNotIn(b'SECONDARY', payload(self.registry.wire(b'!maut-num,AS64496\n')))

    def test_tcp_pipeline_exact_frames(self):
        raw = self.registry.wire(b'!!\r\n!gAS64496\r\n!6AS64496\r\n!q\r\n')
        # !! has no reply; each query must have its own byte-exact frame.
        first, _, rest = raw.partition(b'\n')
        size = int(first[1:]); frame = first+b'\n'+rest[:size+2]
        self.assertIn(b'192.0.2.0/24', payload(frame))
        self.assertEqual(payload(rest[size+2:]), b'2001:db8:100::/48\n')

    def test_parallel_clients_do_not_change_each_others_sources(self):
        def lookup(n):
            source = 'EXAMPLE' if n%2 else 'SECOND'
            status, raw, _ = self.lookup('!maut-num,AS64496', source)
            self.assertEqual(status, 200)
            self.assertIn(('source: '+source).encode(), raw)
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(lookup, range(24)))

    def test_graphql_redacts_authentication(self):
        data = self.graphql('{ rpslObjects(rpslPk:["DOCS-MNT"]) { rpslPk objectText } }')
        text = data['data']['rpslObjects'][0]['objectText']
        self.assertIn('DOCS-MNT', text)
        self.assertNotIn('auth:', text.lower())
        self.assertNotIn('DummyValue', text)

    def test_graphql_introspection_has_real_query_fields(self):
        data = self.graphql('{ __schema { queryType { fields { name } } } }')
        names = {f['name'] for f in data['data']['__schema']['queryType']['fields']}
        self.assertTrue({'rpslObjects','databaseStatus','asnPrefixes','asSetPrefixes','recursiveSetMembers'} <= names)

    def test_graphql_inverse_filters_share_redaction_and_class_constraints(self):
        rows = self.graphql('{rpslObjects(mntBy:["DOCS-MNT"],sources:["EXAMPLE"],objectClass:["route6"]){rpslPk objectClass source objectText}}')
        self.assertNotIn('errors', rows)
        self.assertTrue(rows['data']['rpslObjects'])
        for row in rows['data']['rpslObjects']:
            self.assertEqual(row['objectClass'], 'route6')
            self.assertEqual(row['source'], 'EXAMPLE')
            self.assertNotIn('auth:', row['objectText'].lower())
        denied = self.graphql('{rpslObjects(mntBy:["DOCS-MNT"],sources:["UNCONFIGURED"]){rpslPk}}')
        self.assertTrue(denied.get('errors'))
        empty = self.graphql('{rpslObjects(mntBy:["DOCS-MNT"],techC:["ABSENT-TEST"]){rpslPk}}')
        self.assertEqual(empty['data']['rpslObjects'], [])

    def test_large_mirrored_record_is_retained_but_public_queries_fail_with_limits(self):
        registry = Registry()
        try:
            registry.config.write_text(registry.config.read_text().replace('max_snapshot_bytes = 262144', 'max_snapshot_bytes = 4194304') + '\n[whois]\nmax_object_bytes = 2097152\n')
            fixture = registry.root / 'large-policy.rpsl'
            fixture.write_text('filter-set: FLTR-LARGE\nfilter: ' + 'AS64496 OR ' * 220000 + 'AS64497\nsource: EXAMPLE\n')
            registry.cli('import', 'snapshot', '--source', 'EXAMPLE', '--file', str(fixture))
            registry.start()
            self.assertEqual(registry.wire(b'!mfilter-set,FLTR-LARGE\n'), b'F Too many results\n')
            status, raw, _ = registry.request('/v1/whois/?q=%21mfilter-set%2CFLTR-LARGE')
            self.assertEqual(status, 400)
            self.assertIn(b'Too many results', raw)
            status, raw, _ = registry.request('/graphql/', 'POST', json.dumps({'query':'{rpslObjects(rpslPk:["FLTR-LARGE"]){objectText}}'}), {'Content-Type':'application/json'})
            self.assertEqual(status, 200)
            self.assertIn('resource limits', json.loads(raw)['errors'][0]['message'])
            self.assertLess(len(raw), 1024)
            self.assertIn(b'rust-irrd', registry.wire(b'!v\n'))
            registry.stop()
            exported = registry.root / 'export.rpsl'
            registry.cli('export', 'snapshot', '--source', 'EXAMPLE', '--file', str(exported), '--include-sensitive')
            self.assertEqual(exported.read_text().rstrip(), fixture.read_text().rstrip())
            registry.cli('database', 'verify')
        finally:
            registry.close()

    def test_graphql_unknown_source_is_an_error(self):
        self.assertTrue(self.graphql('{ rpslObjects(sources:["ABSENT"]) { rpslPk } }').get('errors'))

    def test_graphql_unknown_field_is_an_error(self):
        self.assertTrue(self.graphql('{ unsupportedParityClaim }').get('errors'))

    def test_graphql_read_only_schema_rejects_mutation(self):
        self.assertTrue(self.graphql('mutation { deleteEverything }').get('errors'))
        self.assertEqual(self.lookup('!gAS64496')[0], 200)

    def test_graphql_syntax_error_does_not_stop_server(self):
        self.assertTrue(self.graphql('{ rpslObjects(').get('errors'))
        self.assertEqual(self.lookup('!gAS64496')[0], 200)

    def test_graphql_source_precedence(self):
        data = self.graphql('{ rpslObjects(rpslPk:["AS64496"],sources:["SECOND"]) { source objectText } }')
        self.assertEqual(data['data']['rpslObjects'][0]['source'], 'SECOND')

    def test_key_pagination_has_no_duplicate_or_missing_keys(self):
        path = '/v1/irr/objects?source=EXAMPLE&class=as-set&limit=1'
        status, raw, _ = self.registry.request(path)
        self.assertEqual(status, 200); first = json.loads(raw)
        self.assertEqual(len(first['keys']), 1)
        status, raw, _ = self.registry.request(path+'&'+urlencode({'after':first['next_cursor']}))
        self.assertEqual(status, 200); second = json.loads(raw)
        self.assertEqual(len(second['keys']), 1)
        self.assertIsNone(second['next_cursor'])
        self.assertEqual(set(first['keys']+second['keys']), {'AS64496:AS-DOCS','AS64496:AS-CHILD'})

    def test_local_probes_and_prometheus(self):
        status, raw, headers = self.registry.request('/healthz')
        self.assertEqual((status, raw), (200, b'ok\n'))
        self.assertEqual(headers.get('cache-control'), 'no-store')
        status, raw, _ = self.registry.request('/readyz')
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw), {'ready': True, 'waiting_for': []})
        status, raw, headers = self.registry.request('/metrics')
        self.assertEqual(status, 200)
        self.assertIn('version=0.0.4', headers['content-type'])
        self.assertIn(b'rirrd_source_objects{source="SECOND"} 2\n', raw)
        self.assertIn(b'rirrd_rpki_configured 0\n', raw)
        self.assertIn(b'rirrd_ready 1\n', raw)
        self.assertNotIn(b'rirrd_http_requests_total', raw)
        samples = [line for line in raw.splitlines() if not line.startswith(b'#')]
        self.assertEqual(len({line.split()[0] for line in samples}), len(samples))
        for sample in samples:
            self.assertGreaterEqual(float(sample.split()[1]), 0)
        for path in ('/healthz', '/metrics', '/readyz'):
            self.assertEqual(self.registry.request(path, headers={'X-RIRRd-Client': '192.0.2.1'})[0], 404)
            self.assertEqual(self.registry.request(path, headers={'Host': 'example.invalid'})[0], 400)

    def test_readiness_tracks_committed_visible_sources(self):
        registry = Registry()
        self.addCleanup(registry.close)
        cfg = registry.config.read_text().replace('["EXAMPLE", "SECOND"]', '["EXAMPLE", "SECOND", "EMPTY"]')
        registry.config.write_text(cfg)
        registry.start()
        self.assertEqual(registry.request('/healthz')[0], 200)
        status, raw, _ = registry.request('/readyz')
        self.assertEqual(status, 503)
        self.assertEqual(json.loads(raw), {'ready': False, 'waiting_for': ['EMPTY']})
        metrics = registry.request('/metrics')[1]
        self.assertIn(b'rirrd_ready 0\n', metrics)
        self.assertIn(b'rirrd_source_objects{source="EMPTY"} 0\n', metrics)
        registry.stop()
        registry.config.write_text(cfg + 'http_sources = ["SECOND"]\n')
        registry.start()
        self.assertEqual(registry.request('/readyz')[0], 200)
        metrics = registry.request('/metrics')[1]
        self.assertIn(b'rirrd_objects 2\n', metrics)
        self.assertNotIn(b'EXAMPLE', metrics)
        self.assertNotIn(b'EMPTY', metrics)

    def test_retired_validator_endpoints_are_absent(self):
        for path in ['/v1/rpki/status', '/v1/rpki/validate?prefix=192.0.2.0/24&origin=AS64496']:
            self.assertEqual(self.registry.request(path)[0], 404)
        self.assertEqual(self.registry.request('/v1/rpki/validate', 'POST', '{}', {'Content-Type':'application/json'})[0], 404)

    def test_disabled_submission_has_no_write_endpoint(self):
        self.assertEqual(self.registry.request('/v1/submit/', 'POST', '{}', {'Content-Type':'application/json'})[0], 404)
        self.assertEqual(self.lookup('!gAS64496')[0], 200)

    def test_bad_host_is_rejected_before_every_surface(self):
        for path in ['/graphql/','/v1/whois/?q=AS64496','/ui/meta.json','/v1/irr/objects?source=EXAMPLE&class=route','/v1/rpki/status']:
            with self.subTest(path=path):
                self.assertEqual(self.registry.request(path, headers={'Host':'untrusted.example.invalid'})[0], 400)

    def test_duplicate_host_rejected(self):
        raw = self.registry.wire(b'GET /ui/meta.json HTTP/1.1\r\nHost: localhost\r\nHost: evil.example.invalid\r\nConnection: close\r\n\r\n', http=True)
        self.assertTrue(raw.startswith(b'HTTP/1.1 400 '))

    def test_source_selection_is_stateless_over_http(self):
        self.assertIn(b'SECONDARY', self.lookup('!maut-num,AS64496', 'SECOND')[1])
        self.assertNotIn(b'SECONDARY', self.lookup('!maut-num,AS64496', None)[1])


def tcp_case(query, expected):
    def test(self):
        raw = self.registry.wire(query.encode()+b'\n')
        if expected is None:
            self.assertEqual(raw, b'D\n')
        elif expected is False:
            self.assertTrue(raw.startswith(b'F'), raw)
        else:
            body = payload(raw)
            self.assertIn(expected.encode(), body)
            self.assertNotIn(b'DummyValue', body)
            self.assertNotIn(b'auth:', body)
    return test


for name, query, expected in [
    ('exact_asn','!maut-num,AS64496','DOCS-ONE'),
    ('case_folded_asn','!maut-num,as64496','DOCS-ONE'),
    ('v4_origin','!gAS64497','198.51.100.0/24'),
    ('v6_origin','!6AS64497','2001:db8:200::/48'),
    ('v4_exact','!r192.0.2.0/24','192.0.2.0/24'),
    ('v6_exact','!r2001:db8:100::/48','2001:db8:100::/48'),
    ('v4_no_false_cover','!r192.0.2.0/25',None),
    ('v6_no_false_cover','!r2001:db8:100:1::/64',None),
    ('v4_strict_cover','!r192.0.2.0/25,l','192.0.2.0/24'),
    ('v6_strict_cover','!r2001:db8:100:1::/64,l','2001:db8:100::/48'),
    ('v4_more_specific','!r192.0.2.0/23,M','192.0.2.0/24'),
    ('v6_more_specific','!r2001:db8::/32,M','2001:db8:100::/48'),
    ('recursive_members','!iAS64496:AS-DOCS,1','AS64497'),
    ('recursive_v4','!a4AS64496:AS-DOCS','198.51.100.0/24'),
    ('recursive_v6','!a6AS64496:AS-DOCS','2001:db8:200::/48'),
    ('redacted_maintainer','!mmntner,DOCS-MNT','DOCS-MNT'),
    ('absent_object','!maut-num,AS64511',None),
    ('absent_origin','!gAS64511',None),
    ('malformed_prefix','!r192.0.2.0/999',False),
    ('unknown_command','!unsupported',False),
]:
    setattr(Protocols, 'test_tcp_'+name, tcp_case(query, expected))


def http_case(path, status, contains=None):
    def test(self):
        actual, raw, _ = self.registry.request(path)
        self.assertEqual(actual, status, raw[:200])
        if contains:
            self.assertIn(contains.encode(), raw)
        if status==204:
            self.assertEqual(raw, b'')
        self.assertNotIn(b'DummyValue', raw)
    return test


for name, path, status, contains in [
    ('origin_v4','/v1/whois/?q=%21gAS64496&sources=EXAMPLE',200,'192.0.2.0/24'),
    ('origin_v6','/v1/whois/?q=%216AS64496&sources=EXAMPLE',200,'2001:db8:100::/48'),
    ('absent','/v1/whois/?q=%21gAS64511',204,None),
    ('missing_query','/v1/whois/',400,None),
    ('unknown_source','/v1/whois/?q=AS64496&sources=ABSENT',400,None),
    ('null_query','/v1/whois/?q=%00',400,None),
    ('newline_query','/v1/whois/?q=AS64496%0A%21gAS64497',400,None),
    ('oversized_query','/v1/whois/?q='+('A'*5000),400,None),
    ('unknown_browse_source','/v1/irr/objects?source=ABSENT&class=route',400,None),
    ('maintainer_keys_redacted','/v1/irr/objects?source=EXAMPLE&class=mntner',200,'DOCS-MNT'),
    ('oversized_page','/v1/irr/objects?source=EXAMPLE&class=route&limit=101',400,None),
    ('bad_cursor','/v1/irr/objects?source=EXAMPLE&class=route&after=%00',400,None),
    ('console','/ui/',200,'Registry explorer'),
    ('metadata','/ui/meta.json',200,'EXAMPLE'),
    ('unrelated_path','/not-an-api',404,None),
]:
    setattr(Protocols, 'test_http_'+name, http_case(path, status, contains))


class Recovery(unittest.TestCase):
    def setUp(self):
        self.registry = Registry()
        self.addCleanup(self.registry.close)

    def test_invalid_import_preserves_committed_source(self):
        file = self.registry.root/'bad.rpsl'; file.write_text('route: malformed\nsource: EXAMPLE\n')
        self.assertNotEqual(self.registry.cli('import','snapshot','--source','EXAMPLE','--file',str(file),success=False).returncode,0)
        self.registry.cli('database','verify')
        self.registry.start()
        self.assertIn(b'192.0.2.0/24', payload(self.registry.wire(b'!gAS64496\n')))

    def test_invalid_config_does_not_create_database(self):
        config = self.registry.root/'invalid.toml';config.write_text('database="must-not-exist.redb"\nsources=["EXAMPLE"]\nlisten="127.0.0.1:0"\ndatabase_cache_mib=0\n')
        self.assertNotEqual(self.registry.cli('config','check',config=config,success=False).returncode,0)
        self.assertFalse((self.registry.root/'must-not-exist.redb').exists())

    def test_restart_reopens_the_same_committed_database(self):
        self.registry.start(); first=payload(self.registry.wire(b'!6AS64496\n'));self.registry.stop()
        self.registry.cli('database','verify');self.registry.start()
        self.assertEqual(payload(self.registry.wire(b'!6AS64496\n')),first)

    def test_backup_restore_and_checksum_rejection(self):
        archive=self.registry.root/'registry.backup'
        self.registry.cli('database','backup','--file',str(archive))
        config=self.registry.root/'restore.toml';config.write_text(self.registry.config.read_text().replace('registry.redb','restored.redb'))
        self.registry.cli('database','restore','--file',str(archive),config=config)
        self.registry.cli('database','verify',config=config)
        # A second destination must not be silently overwritten.
        self.assertNotEqual(self.registry.cli('database','restore','--file',str(archive),config=config,success=False).returncode,0)
        damaged=bytearray(archive.read_bytes());damaged[-1]^=1;archive.write_bytes(damaged)
        config.write_text(config.read_text().replace('restored.redb','damaged.redb'))
        self.assertNotEqual(self.registry.cli('database','restore','--file',str(archive),config=config,success=False).returncode,0)
        self.assertFalse((self.registry.root/'damaged.redb').exists())


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary',type=Path,required=True);parser.add_argument('--report',type=Path,required=True)
    args=parser.parse_args();os.environ['RIRRD_TEST_BINARY']=str(args.binary.resolve())
    suite=unittest.defaultTestLoader.loadTestsFromModule(__import__(__name__))
    result=unittest.TextTestRunner(verbosity=2,resultclass=Result).run(suite)
    write(args.report,getattr(result,'records',[]))
    raise SystemExit(not result.wasSuccessful())
