#!/usr/bin/env python3
"""Compare protocol CPU/latency with private synthetic DBs and exact reply checks.

Uses only loopback ephemeral ports. No serving files or external network access.
"""
import argparse,hashlib,http.client,json,os,queue,shutil,socket,statistics,subprocess,tempfile,threading,time
from pathlib import Path


def digest(path):
    return hashlib.file_digest(path.open('rb'),'sha256').hexdigest()


def cli(binary,config,*args):
    result=subprocess.run([str(binary),'--config',str(config),*map(str,args)],capture_output=True,timeout=90)
    if result.returncode:raise RuntimeError(result.stderr.decode(errors='replace')[-1000:])
    return result


def cpu(pid):
    fields=Path('/proc',str(pid),'stat').read_text().rsplit(')',1)[1].split()
    return (int(fields[11])+int(fields[12]))/os.sysconf('SC_CLK_TCK')


def frame(stream):
    status=stream.readline()
    if not status.startswith(b'A'):raise AssertionError(('Expected success frame',status))
    count=int(status[1:]);payload=stream.read(count)
    if len(payload)!=count or stream.readline()!=b'C\n':raise AssertionError('Incorrect A framing')
    return payload


def run(binary,config,queries,warmup):
    child=subprocess.Popen([str(binary),'--config',str(config),'server'],stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,
        text=True,env={**os.environ,'RUST_LOG':'info'})
    ready=queue.Queue()
    def logs():
        for line in child.stderr:
            try:fields=json.loads(line)['fields']
            except (ValueError,KeyError):continue
            if fields.get('message') in ('WHOIS listening','GraphQL listening'):
                ready.put((fields['message'],int(fields['address'].rsplit(':',1)[1])))
    reader=threading.Thread(target=logs,daemon=True);reader.start()
    try:
        ports=dict(ready.get(timeout=30) for _ in range(2))
        connection=http.client.HTTPConnection('127.0.0.1',ports['GraphQL listening'],timeout=15)
        wire=None;stream=None
        template='query Lookup($keys:[String!],$show:Boolean!){rpslObjects(rpslPk:$keys){...Fields ... on RPSLAutNum{asName remarks @include(if:$show)}}} fragment Fields on RPSLObject{rpslPk source objectClass}'
        def request_http(path,body=None):
            connection.request('POST' if body else 'GET',path,body,{'Content-Type':'application/json'})
            response=connection.getresponse();payload=response.read()
            if response.status!=200:raise AssertionError((response.status,payload[:160]))
            if body and json.loads(payload).get('errors'):raise AssertionError(payload[:300])
            return payload
        def request(kind,index):
            if kind=='tcp_exact':
                wire.sendall(('!maut-num,AS'+str(64500+index%21)+'\n').encode());return frame(stream)
            if kind=='tcp_origin':wire.sendall(b'!gAS64496\n');return frame(stream)
            if kind=='http_bulk':return request_http('/v1/whois/?q=MNT-BENCH')
            return request_http('/graphql/',json.dumps({'query':template,'variables':{'keys':['AS'+str(64500+index%21)],'show':bool(index%2)}}))
        result={}
        for kind in ('tcp_exact','tcp_origin','http_bulk','graphql_template'):
            if kind.startswith('tcp_'):
                wire=socket.create_connection(('127.0.0.1',ports['WHOIS listening']),timeout=15)
                wire.setsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY,1)
                wire.sendall(b'!!\n');stream=wire.makefile('rb')
            for index in range(warmup):request(kind,index)
            times=[];reply=hashlib.sha256();size=0;before=cpu(child.pid);start=time.perf_counter()
            for index in range(queries):
                tick=time.perf_counter_ns();data=request(kind,index)
                times.append((time.perf_counter_ns()-tick)/1e6);reply.update(data);size+=len(data)
            elapsed=time.perf_counter()-start;used=cpu(child.pid)-before;times.sort()
            result[kind]={'queries':queries,'qps':queries/elapsed,'p50_ms':statistics.median(times),
                'p95_ms':times[max(0,int(.95*len(times))-1)],'server_cpu_ms_per_query':used*1000/queries,
                'response_bytes':size,'response_sha256':reply.hexdigest()}
            if kind.startswith('tcp_'):
                stream.close();wire.close()
        connection.close()
        return result
    finally:
        child.terminate()
        try:child.wait(timeout=10)
        except subprocess.TimeoutExpired:child.kill();child.wait()
        reader.join(timeout=3);child.stderr.close()


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--baseline',type=Path,required=True);parser.add_argument('--candidate',type=Path,required=True)
    parser.add_argument('--queries',type=int,default=300);parser.add_argument('--rounds',type=int,default=3)
    parser.add_argument('--report',type=Path,required=True);args=parser.parse_args()
    if not 1<=args.queries<=900 or not 1<=args.rounds<=10:parser.error('bounded query/round counts required')
    args.baseline=args.baseline.resolve();args.candidate=args.candidate.resolve()
    with tempfile.TemporaryDirectory(prefix='rirrd-protocol-bench-',dir='/var/tmp') as directory:
        work=Path(directory);sources=['TEST'+str(i) for i in range(21)]
        def configuration(db):
            return 'database='+json.dumps(str(db))+'\nsources='+json.dumps(sources)+'\nlisten="127.0.0.1:0"\nhttp_listen="127.0.0.1:0"\nmax_snapshot_bytes=16777216\nmax_connections=32\ndatabase_cache_mib=32\nworker_threads=2\nmax_blocking_threads=8\nio_timeout_seconds=15\n'
        seed=work/'seed.toml';seed.write_text(configuration(work/'seed.redb'))
        for index,source in enumerate(sources):
            records=[f'aut-num: AS{64500+index}\nas-name: BENCH\nremarks: Synthetic\nsource: {source}\n\n']
            if index<8:records.append(f'mntner: MNT-BENCH\nauth: BCRYPT-PW PRIVATE-NOT-RETURNED\nremarks: '+('public text '*700)+f'\nsource: {source}\n\n')
            if index==0:
                records.extend(f'route: 10.{i//256}.{i%256}.0/24\norigin: AS64496\nsource: {source}\n\n' for i in range(4096))
            file=work/'source.rpsl';file.write_text(''.join(records));cli(args.baseline,seed,'import','snapshot','--source',source,'--file',file)
        results=[]
        for round_index in range(args.rounds):
            order=[('baseline',args.baseline),('candidate',args.candidate)]
            if round_index%2:order.reverse()
            for label,binary in order:
                db=work/(label+'.redb');shutil.copyfile(work/'seed.redb',db)
                config=work/(label+'.toml');config.write_text(configuration(db))
                result=run(binary,config,args.queries,20)
                print(json.dumps({'round':round_index,'binary':label,'results':result}),flush=True)
                results.append({'round':round_index,'binary':label,'results':result})
        summary={}
        for kind in results[0]['results']:
            before=[r['results'][kind] for r in results if r['binary']=='baseline']
            after=[r['results'][kind] for r in results if r['binary']=='candidate']
            if len({r['response_sha256'] for r in before+after})!=1:raise AssertionError(('Wire regression',kind))
            summary[kind]={metric:{'baseline_median':statistics.median(r[metric] for r in before),
                                  'candidate_median':statistics.median(r[metric] for r in after)}
                           for metric in ('qps','p50_ms','p95_ms','server_cpu_ms_per_query')}
        report={'scope':'Synthetic loopback protocol microbenchmark; concurrent host load, not production capacity',
            'baseline_sha256':digest(args.baseline),'candidate_sha256':digest(args.candidate),'queries':args.queries,
            'rounds':args.rounds,'sources':21,'routes':4096,'results':results,'summary':summary}
        args.report.parent.mkdir(parents=True,exist_ok=True);args.report.write_text(json.dumps(report,indent=2)+'\n')
        print(json.dumps({'summary':summary,'report':str(args.report)}),flush=True)

if __name__=='__main__':main()
