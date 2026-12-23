#!/usr/bin/env python3
"""Exercise the real read-only dashboard in Chromium over DevTools pipes."""
import argparse
import base64
import json
import os
from pathlib import Path
import select
import signal
import sys
import shlex
import shutil
import subprocess
import tempfile
import time
from urllib.parse import parse_qs, urlsplit


class Browser:
    def __init__(self, executable, profile, extra_args=(), startup_timeout=60, startup=None):
        command=[executable,'--headless','--no-sandbox','--disable-gpu','--disable-background-networking','--no-first-run','--remote-debugging-pipe','--user-data-dir='+profile, *extra_args]
        self.startup = startup
        self.started = time.monotonic()
        if startup is not None:
            startup.update(phase='spawn', spawned=False, requests=0, bytes_read=0, frames=0,
                           first_byte_ms=None, eof=False, completed=[])
        self.stderr=tempfile.TemporaryFile()
        try:
            self.child=subprocess.Popen(['bash','-c','exec '+shlex.join(command)+' 3<&0 4>&1'],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=self.stderr,start_new_session=True)
        except OSError:
            self.stderr.close()
            raise
        if startup is not None:
            startup['spawned'] = True
        self.sequence=0;self.buffer=b'';self.events=[]
        try:
            target=self.call('Target.createTarget',{'url':'about:blank'},timeout=startup_timeout)['targetId']
            self.session=self.call('Target.attachToTarget',{'targetId':target,'flatten':True})['sessionId']
            self.call('Page.enable',session=True);self.call('Network.enable',session=True)
            self.call('Runtime.enable',session=True)
        except Exception as error:
            if startup is not None:
                self.record_startup()
                startup['failure'] = ('timeout' if str(error).startswith('browser timed out:')
                                      else type(error).__name__)
                self.close()
                raise
            self.stderr.seek(0,os.SEEK_END);self.stderr.seek(max(0,self.stderr.tell()-4000))
            diagnostic=self.stderr.read().decode('utf-8',errors='replace')
            self.close()
            raise RuntimeError(str(error)+(('\nBrowser startup diagnostics:\n'+diagnostic) if diagnostic else '')) from error

        if startup is not None:
            startup['phase'] = 'ready'
            self.record_startup()
        self.startup = None

    def record_startup(self):
        self.startup.update(exit_code=self.child.poll(), elapsed_ms=self.elapsed_ms(),
                            stderr_bytes=os.fstat(self.stderr.fileno()).st_size)

    def elapsed_ms(self):
        return round((time.monotonic() - self.started) * 1000)

    def call(self,method,params=None,session=False,timeout=25):
        startup = self.startup
        if startup is not None:
            startup['phase'] = method
        self.sequence+=1
        message={'id':self.sequence,'method':method,'params':params or {}}
        if session:message['sessionId']=self.session
        self.child.stdin.write(json.dumps(message).encode()+b'\0');self.child.stdin.flush()
        if startup is not None:
            startup['requests'] += 1
        deadline=time.monotonic()+timeout
        while True:
            if b'\0' not in self.buffer:
                remaining=deadline-time.monotonic()
                if remaining<=0 or not select.select([self.child.stdout],[],[],remaining)[0]:raise RuntimeError('browser timed out: '+method)
                block=os.read(self.child.stdout.fileno(),65536)
                if startup is not None:
                    if block and not startup['bytes_read']:
                        startup['first_byte_ms'] = self.elapsed_ms()
                    startup['bytes_read'] += len(block)
                    startup['eof'] = not block
                if not block:raise RuntimeError('browser exited: '+method)
                self.buffer+=block;continue
            raw,self.buffer=self.buffer.split(b'\0',1)
            response=json.loads(raw)
            if startup is not None:
                startup['frames'] += 1
            if response.get('id')==self.sequence:
                if 'error' in response:raise RuntimeError(response['error'])
                if startup is not None:
                    startup['completed'].append(method)
                return response.get('result',{})
            self.events.append(response)

    def js(self,expression):
        result=self.call('Runtime.evaluate',{'expression':expression,'returnByValue':True,'awaitPromise':True},session=True)
        if 'exceptionDetails' in result:raise RuntimeError(result['exceptionDetails'])
        return result['result'].get('value')

    def wait(self,condition):
        # Page.navigate can return while the old page still owns the runtime.
        # Only retry lost contexts. Keep one deadline across all navigations.
        handover = {'Inspected target navigated or closed', 'Cannot find context with specified id',
                    'Execution context was destroyed.'}
        end = time.monotonic() + 10
        while (remaining := int((end - time.monotonic()) * 1000)) > 0:
            try:
                self.js('new Promise((resolve,reject)=>{const end=Date.now()+' + str(remaining) +
                        ';function check(){if(' + condition + '){resolve(true)}else if(Date.now()>end){'
                        'reject(new Error("UI condition timed out"))}else{setTimeout(check,25)}}check()})')
                return
            except RuntimeError as error:
                detail = error.args[0] if error.args else None
                if (not isinstance(detail, dict) or detail.get('code') != -32000
                        or detail.get('message') not in handover):
                    raise
                time.sleep(.025)
        raise RuntimeError('UI condition timed out during navigation')

    def close(self):
        try:os.killpg(self.child.pid,signal.SIGTERM)
        except ProcessLookupError:pass
        try:self.child.wait(timeout=5)
        except subprocess.TimeoutExpired:self.child.kill();self.child.wait()
        # Chromium subprocesses may finish profile writes after the browser exits.
        try:os.killpg(self.child.pid,signal.SIGKILL)
        except ProcessLookupError:pass
        self.child.stdin.close();self.child.stdout.close()
        self.stderr.close()


def check_query_edits(browser, url):
    """Exercise query presets, edits and a response arriving after a scope change."""
    preset = urlsplit(url)._replace(query='task=origin6&value=64497&run=1', fragment='query')
    browser.call('Page.navigate', {'url': preset.geturl()}, True)
    browser.wait('document.getElementById("query-result")?.textContent === "2001:db8:200::/48"')
    assert not browser.js('new URLSearchParams(location.search).has("run")')

    def command():
        curl = browser.js('document.getElementById("query-command").textContent')
        return parse_qs(urlsplit(curl.split("'")[1]).query)['q'][0]

    def edit(field, value):
        event = 'input' if field == 'value' else 'change'
        browser.js(f'''(() => {{
            const field = document.getElementById("query-{field}");
            field.value = {json.dumps(value)};
            field.dispatchEvent(new Event("{event}"));
        }})()''')

    def cleared():
        return browser.js('''document.getElementById("query-result").textContent === "No query submitted." &&
            !document.getElementById("result-count").textContent &&
            document.getElementById("result-preview-note").hidden &&
            document.getElementById("copy-result").disabled &&
            document.getElementById("download-result").disabled &&
            document.getElementById("query-cancel").hidden &&
            !document.getElementById("query-submit").disabled''')

    assert command() == '!6AS64497'
    for field, value, expected in [('family', '4', '!gAS64497'), ('source', 'EXAMPLE', '!gAS64497'),
                                   ('kind', 'object', 'AS64497'), ('value', '64496', 'AS64496')]:
        edit(field, value)
        assert cleared(), field
        assert command() == expected
        browser.js('document.getElementById("query-form").requestSubmit()')
        browser.wait('!document.getElementById("copy-result").disabled')
    assert 'AS64496' in browser.js('document.getElementById("query-result").textContent')
    browser.js('document.querySelector("[data-task=origin4]").click()')
    assert cleared()

    # Hold a response across an edit even if the fetch implementation ignores abort.
    browser.js('''(() => {
        const original = window.fetch;
        window.fetch = (url, options) => {
            if (!String(url).startsWith("/v1/whois/")) return original(url, options);
            window.fetch = original;
            window.pendingSignal = options.signal;
            return new Promise(resolve => { window.finishOld = resolve; });
        };
        document.getElementById("query-form").requestSubmit();
    })()''')
    assert browser.js('!window.pendingSignal.aborted && !document.getElementById("query-cancel").hidden')
    edit('value', '64497')
    assert browser.js('window.pendingSignal.aborted') and cleared()
    browser.js('document.getElementById("query-form").requestSubmit()')
    browser.wait('document.getElementById("query-result").textContent === "198.51.100.0/24"')
    browser.js('window.finishOld(new Response("192.0.2.0/24")); new Promise(resolve => setTimeout(resolve, 0))')
    assert browser.js('document.getElementById("query-result").textContent') == '198.51.100.0/24'
    assert not browser.js('document.getElementById("download-result").disabled')
    edit('kind', 'object')
    for value, expected in [('::1', '-L ::1/128'), ('::/0', '-x ::/0'), ('::ffff:192.0.2.1', '-L ::ffff:192.0.2.1/128')]:
        edit('value', value)
        assert command() == expected


def check_cards(browser):
    """Answers read as cards by default, with the RPSL text one click away."""
    browser.js('location.hash="query";document.getElementById("query-kind").value="object";'
               'document.getElementById("query-value").value="AS64496:AS-DOCS";'
               'document.getElementById("query-form").requestSubmit()')
    browser.wait('document.querySelectorAll("#result-cards .object-card").length === 1')
    assert browser.js('document.getElementById("query-result").hidden')
    assert browser.js('document.querySelector("#result-cards h3").textContent') == 'AS64496:AS-DOCS'
    browser.js('document.querySelector("#result-view [data-view=text]").click()')
    assert browser.js('!document.getElementById("query-result").hidden && document.getElementById("result-cards").hidden')
    browser.js('document.querySelector("#result-view [data-view=cards]").click()')
    # A name inside an object leads to that object.
    browser.js('[...document.querySelectorAll("#result-cards button")].find(b => b.textContent === "AS64496:AS-CHILD").click()')
    browser.wait('document.querySelector("#result-cards h3")?.textContent === "AS64496:AS-CHILD"')


def check_rpki(browser):
    """The fixture export authorizes 192.0.2.0/24 from AS64496, and AS64496 alone for 198.51.100.0/24."""
    def check(prefix, asn=''):
        browser.js(f'''location.hash = "validation";
            document.getElementById("rpki-output").replaceChildren();
            document.getElementById("rpki-prefix").value = {json.dumps(prefix)};
            document.getElementById("rpki-asn").value = {json.dumps(asn)};
            document.getElementById("rpki-form").requestSubmit()''')
        browser.wait('!document.getElementById("rpki-output").hasAttribute("aria-busy") &&'
                     'document.getElementById("rpki-output").childElementCount > 0')
        return browser.js('document.getElementById("rpki-output").textContent')

    reason = 'document.getElementById("rpki-verdict").dataset.reason'
    browser.wait('!document.getElementById("rpki-panel").hidden')
    for prefix, asn, expected in [('192.0.2.0/24', 'AS64496', 'authorized'),
                                  ('192.0.2.0/25', '64496', 'invalid_length'),
                                  ('198.51.100.0/24', 'as64497', 'invalid_asn'),
                                  ('203.0.113.0/24', 'AS64496', 'no_covering_roa')]:
        check(prefix, asn)
        assert browser.js(reason) == expected, prefix
    # One field takes an announcement as people paste it, and the address can be shared.
    check('192.0.2.0/24 AS64496')
    assert browser.js(reason) == 'authorized'
    assert browser.js('location.hash') == '#validation?prefix=192.0.2.0%2F24&asn=64496'
    assert 'registered route' in check('192.0.2.1')
    assert 'AS64497' in check('AS64497')
    assert browser.js('document.querySelector("#rpki-output .state-chip.invalid strong").textContent') == '1'
    browser.js('document.querySelector("#rpki-output .state-chip.invalid").click()')
    browser.wait('document.querySelector("#rpki-output .state-chip.invalid")?.getAttribute("aria-pressed") === "true"')
    # Pasted markup stays text and never becomes a request.
    browser.js('document.getElementById("rpki-prefix").value = "<b>x</b>"; document.getElementById("rpki-form").requestSubmit()')
    assert 'Enter a prefix' in browser.js('document.getElementById("rpki-result").textContent')


def main():
    parser=argparse.ArgumentParser(description='Check the independent bundled RIRRd console')
    parser.add_argument('--url',required=True)
    parser.add_argument('--mode',choices=['live'],required=True)
    parser.add_argument('--browser',default=shutil.which('chromium') or shutil.which('google-chrome'))
    parser.add_argument('--screenshots',type=Path)
    parser.add_argument('--rpki',action='store_true',help='the instance has the fixture RPKI export')
    args=parser.parse_args()
    if not args.browser:parser.error('Chromium or Google Chrome is required')
    with tempfile.TemporaryDirectory(prefix='rirrd-console-browser-') as profile:
        browser=Browser(args.browser,profile)
        try:
            browser.call('Page.navigate',{'url':args.url},True)
            browser.wait('document.getElementById("query-submit") && !document.getElementById("query-submit").disabled')
            assert browser.js('document.getElementById("mode-badge").textContent')=='Private instance'
            assert not browser.js("document.querySelector('[data-page=network]') !== null")
            assert not browser.js('document.body.textContent.includes("HYEHOST LLC")')
            assert browser.js('document.getElementById("community-link").hidden')
            def query(value,kind='object',family='4',source='EXAMPLE'):
                browser.js('location.hash="query";document.getElementById("query-value").value='+json.dumps(value)+';document.getElementById("query-kind").value='+json.dumps(kind)+';document.getElementById("query-family").value='+json.dumps(family)+';document.getElementById("query-source").value='+json.dumps(source)+';document.getElementById("query-form").requestSubmit()')
                browser.wait('!document.getElementById("query-submit").disabled')
                return browser.js('document.getElementById("query-result").textContent')
            assert 'AS64496' in query('AS64496')
            assert '192.0.2.0/24' in query('192.0.2.0/24')
            assert '192.0.2.0/24' in query('192.0.2.1','covering')
            assert '192.0.2.0/24' in query('192.0.2.0/23','more')
            assert '2001:db8:100::/48' in query('2001:db8:100::/48')
            assert query('AS64496','origin')=='192.0.2.0/24'
            assert query('AS64496','origin','6')=='2001:db8:100::/48'
            assert set(query('AS64496:AS-DOCS','set').splitlines())=={'192.0.2.0/24','198.51.100.0/24'}
            assert set(query('AS64496:AS-DOCS','set','6').splitlines())=={'2001:db8:100::/48','2001:db8:200::/48'}
            assert set(query('AS64496:AS-DOCS','recursive').splitlines())=={'AS64496','AS64497'}
            assert 'No matching' in query('AS64511')
            result=query('DOCS-MNT');assert 'DOCS-MNT' in result and 'auth:' not in result and 'DummyValue' not in result
            browser.js('document.getElementById("query-source").add(new Option("UNKNOWN","UNKNOWN"))')
            query('AS64496',source='UNKNOWN');assert 'HTTP 400' in browser.js('document.getElementById("query-status").textContent')
            browser.js('location.hash="api";document.getElementById("load-schema").click()');browser.wait('!document.getElementById("load-schema").disabled')
            assert 'queryType' in browser.js('document.getElementById("schema-result").textContent')
            browser.js('document.getElementById("graphql-form").requestSubmit()');browser.wait('!document.getElementById("graphql-submit").disabled')
            assert 'databaseStatus' in browser.js('document.getElementById("graphql-result").textContent')
            assert browser.js('document.querySelectorAll("#command-examples .command-card").length')==6
            assert '!6AS64496' in browser.js('document.getElementById("command-examples").textContent')
            check_query_edits(browser, args.url)
            check_cards(browser)
            if args.rpki:check_rpki(browser)
            for width in [320,390,1440]:
                browser.call('Emulation.setDeviceMetricsOverride',{'width':width,'height':1100,'deviceScaleFactor':1,'mobile':width<650},True)
                for page in ['overview','query','sources','api','connect','system']+['validation']*args.rpki:
                    browser.js('location.hash='+json.dumps(page));browser.wait('!document.getElementById("page-'+page+'").hidden')
                    assert browser.js('document.documentElement.scrollWidth<=innerWidth'),(width,page)
            assert not [event for event in browser.events if event.get('method')=='Runtime.exceptionThrown']
            print('Independent self-hosted console: no community directory/hosting data, real object/prefix/v4/v6/set/member queries, credential redaction, schema/workbench, object cards, '+('RPKI checks, 'if args.rpki else'')+'and responsive views passed')
        finally:browser.close()


if __name__=='__main__':main()
