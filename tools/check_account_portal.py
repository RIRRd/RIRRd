#!/usr/bin/env python3
"""Local Chromium + OpenSSL qualification of private authority accounts.

Starts its own synthetic registry and reads verification messages only from
an in-memory loopback SMTP sink. No existing account, mail relay or external
website participates. Requires Linux, libxcrypt, OpenSSL and Chromium.
"""
import argparse
import base64
from contextlib import contextmanager
import ctypes
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import tempfile
import time

from check_dashboard import Browser
from loopback_mail_fixture import deliver


def openssl(*args, data=b''):
    return subprocess.run(['openssl', *args], input=data, stdout=subprocess.PIPE,
                          check=True, timeout=10).stdout


def bcrypt_hash(secret):
    lib = ctypes.CDLL('libcrypt.so.1')
    lib.crypt_gensalt.restype = lib.crypt.restype = ctypes.c_char_p
    salt = lib.crypt_gensalt(b'$2b$', 4, os.urandom(16), 16)
    assert salt
    hashed = lib.crypt(secret.encode(), salt)
    assert hashed and hashed.startswith(b'$2b$04$')
    return hashed.decode()


def request(port, path, payload=None, headers=None):
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=8)
    try:
        conn.request('POST' if payload is not None else 'GET', path, payload, headers or {})
        response = conn.getresponse()
        return response.status, response.headers, response.read(262144)
    finally:
        conn.close()


def fixture(root, binary, admin, maintainer):
    with socket.socket() as registry, socket.socket() as private:
        registry.bind(('127.0.0.1', 0))
        private.bind(('127.0.0.1', 0))
        http = registry.getsockname()[1]
        portal = private.getsockname()[1]
    config = root/'irrd.toml'
    config.write_text(
        'database="registry.redb"\nsources=["TEST"]\nauthoritative_sources=["TEST"]\n'
        'listen="127.0.0.1:0"\nhttp_authoritative_updates=true\n'
        f'http_listen="127.0.0.1:{http}"\nmax_connections=8\nio_timeout_seconds=5\n'
        'worker_threads=2\nmax_blocking_threads=3\ndatabase_cache_mib=16\n'
        'max_snapshot_bytes=65536\n[accounts]\ndirectory="acl"\n'
    )
    for d in ('acl', 'mail', 'notices', 'inbox', 'inbox/cur', 'inbox/new', 'inbox/tmp'):
        (root/d).mkdir(mode=0o700)
    for user in ('admin', 'alex'):
        key = root/(user+'.pem')
        openssl('genpkey', '-algorithm','EC','-pkeyopt','ec_paramgen_curve:P-256','-out',key)
        (root/(user+'.pub')).write_bytes(openssl('pkey','-pubout','-in',key))
    fixture_file = root/'fixture.rpsl'
    fixture_file.write_text('mntner: OWNER-MNT\nmnt-nfy: registry@example.invalid\nauth: BCRYPT-PW ' + bcrypt_hash(maintainer)
                            + '\nmnt-by: OWNER-MNT\nsource: TEST\n')
    base = [binary, '--config', config]
    subprocess.run([*base, 'import','snapshot','--authoritative-restore','--source','TEST',
                    '--file',fixture_file],check=True,timeout=30,stdout=subprocess.DEVNULL)
    subprocess.run([*base, 'account','init','--user','admin','--public-key',root/'admin.pub'],
                   input=(admin+'\n').encode(),check=True,timeout=30)
    return [*base,'server','--account-listen',f'127.0.0.1:{portal}',
            '--account-outbox', root/'mail', '--mail-source','TEST','--mail-outbox',root/'notices',
            '--mail-inbox',root/'inbox','--mail-recipient','updates@example.invalid',
            '--mail-allow-passwords'], http, portal


@contextmanager
def server(command, log, port):
    with log.open('ab') as output, subprocess.Popen(command,stdout=output,stderr=output) as child:
        try:
            for _ in range(150):
                if child.poll() is not None:
                    raise RuntimeError('private test daemon exited during startup')
                try:
                    if request(port,'/')[0] == 200:
                        break
                except OSError:
                    time.sleep(.04)
            else:
                raise RuntimeError('private listener unavailable')
            yield
        finally:
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    child.kill()
                    raise
            assert child.returncode == 0


def access_checks(port, http):
    origin = f'http://127.0.0.1:{port}'
    assert request(http,'/portal.js')[0] == 404
    assert request(port,'/graphql')[0] == 404
    assert request(port,'/',headers={'Host':'wrong.invalid'})[0] == 403
    assert request(port,'/?q=private')[0] == 403
    assert request(port,'/',headers={'X-Forwarded-For':'127.0.0.1'})[0] == 403
    post = {'Content-Type':'application/json','Origin':origin,'X-RIRRd-Portal':'1'}
    assert request(port,'/api/open','{}',{**post,'Origin':'https://other.invalid'})[0] == 403
    assert request(port,'/api/open','{}',{**post,'Sec-Fetch-Site':'cross-site'})[0] == 403
    assert request(port,'/api/open','x'*17000,post)[0] == 413
    status, headers, response = request(port,'/api/open','{}',post)
    assert status == 200 and headers['cache-control'] == 'no-store'
    assert "frame-ancestors 'none'" in headers['content-security-policy']
    cookie = headers['set-cookie']
    assert 'HttpOnly' in cookie and 'SameSite=Strict' in cookie
    post['Cookie'] = cookie.split(';')[0]
    assert request(port,'/api/view','{}',post)[0] == 401
    post['X-RIRRd-CSRF'] = 'A'*43
    assert request(port,'/api/view','{}',post)[0] == 403
    post['X-RIRRd-CSRF'] = json.loads(response)['csrf']
    assert request(port,'/api/view','{}',post)[0] == 200
    assert request(port,'/api/logout','{}',post)[0] == 200
    assert request(port,'/api/view','{}',post)[0] == 403
    print('PASS isolated routes, host, origin, request bounds, CSRF and logout',flush=True)


def submit(http, token, suffix, success):
    text = ('person: Test Operator\naddress: Example Street\nphone: +1 202 555 0100\n'
            f'e-mail: test@example.invalid\nnic-hdl: ID{suffix}-TEST\nmnt-by: OWNER-MNT\nsource: TEST\n')
    payload = {'api_keys':[token],'objects':[{'object_text':text}]}
    status, _, result = request(http,'/v1/submit/',json.dumps(payload),{'Content-Type':'application/json'})
    assert status == 200 and token.encode() not in result
    assert json.loads(result)['summary']['successful_create' if success else 'failed'] == 1


class UI:
    def __init__(self, browser, port, root, images, binary):
        self.b = browser
        self.root = root
        self.url = f'http://127.0.0.1:{port}/'
        self.images = images
        self.binary = binary
        self.sensitive = []

    def enter(self):
        self.b.call('Page.navigate',{'url':self.url},session=True)
        self.b.wait('location.href==='+json.dumps(self.url)+' && document.getElementById("entry")?.hidden===false')

    def screenshot(self, name, width=1280):
        size = {'width':width,'height':840,'deviceScaleFactor':1,'mobile':width<600}
        self.b.call('Emulation.setDeviceMetricsOverride',size,session=True)
        self.b.wait('document.documentElement.scrollWidth<=window.innerWidth')
        if self.images:
            image = self.b.call('Page.captureScreenshot',{'format':'png'},session=True)
            (self.images/(name+'.png')).write_bytes(base64.b64decode(image['data']))

    def click(self, label):
        target = '[...document.querySelectorAll("button")].find(b=>b.offsetWidth&&!b.disabled&&b.textContent==='+json.dumps(label)+')'
        self.b.wait('Boolean('+target+')')
        self.b.js(target+'.click()')

    def field(self, name, value):
        self.b.wait('Boolean(document.getElementById('+json.dumps(name)+'))')
        self.b.js('document.getElementById('+json.dumps(name)+').value='+json.dumps(value)+';true')

    def challenge(self, actor, password=None, secret=None, code=None, failure=False):
        self.b.wait('Boolean(document.getElementById("challenge"))')
        message = self.b.js('document.getElementById("challenge").textContent')
        assert message.startswith('RIRRd-Account-v1\n') and f'\nuser: {actor}\n' in message
        proof = self.root/'proof.der'
        proof.write_bytes(openssl('dgst','-sha256','-sign',self.root/(actor+'.pem'),data=message.encode()))
        document = self.b.call('DOM.getDocument',session=True)
        field = self.b.call('DOM.querySelector',{'nodeId':document['root']['nodeId'],'selector':'#proof'},session=True)
        self.b.call('DOM.setFileInputFiles',{'nodeId':field['nodeId'],'files':[str(proof)]},session=True)
        if password:
            self.field('password',password)
        if secret:
            self.field('secret',secret)
            if self.b.js('Boolean(document.getElementById("confirm"))'):
                self.field('confirm',secret)
        if code:
            self.field('code',code)
        self.click('Verify and continue')
        self.b.wait('!document.getElementById("challenge")')
        failed = self.b.js('document.getElementById("task").textContent==="Verification failed"')
        assert failed == failure
        if failure:
            self.click('Return')

    def login(self, user, password, failure=False):
        self.field('username',user)
        self.click('Prepare challenge')
        self.challenge(user,password,failure=failure)
        if not failure:
            self.b.wait('document.getElementById("operator").textContent==='+json.dumps(user))
            assert not self.b.js('document.cookie.includes("rirrd_operator_")')

    def logout(self):
        self.click('Sign out')
        self.b.wait('document.getElementById("status").textContent==="Signed out."')

    def mail(self, to):
        outbox = self.root/'mail'
        for _ in range(70):
            queued = list(outbox.glob('*.json'))
            if queued:
                break
            time.sleep(.04)
        else:
            raise RuntimeError('expected local verification envelope')
        assert len(queued) == 1 and queued[0].stat().st_mode & 0o777 == 0o600
        assert json.loads(queued[0].read_text())['expires'] > time.time()
        [message] = deliver(self.binary, outbox)
        assert message['To'] == to and message['Subject'] == 'RIRRd operator verification'
        assert not queued[0].exists() and not deliver(self.binary, outbox)
        text = message.get_content().replace('\r\n','\n')
        code = re.search(r'\n\n([a-zA-Z0-9_-]{32})\n\n',text)[1]
        self.sensitive.append(code)
        return code

    def scope(self):
        self.b.wait('Boolean(document.getElementById("days"))')
        for name,value in [('operations','create'),('classes','person')]:
            self.b.js('document.querySelector('+json.dumps(f'input[name="{name}"][value="{value}"]')+').click()')
        self.click('Review scope')

    def token(self, user, password):
        self.click('Issue token')
        self.scope()
        self.challenge(user,password)
        self.b.wait('Boolean(document.getElementById("issued-token"))')
        value = self.b.js('document.getElementById("issued-token").textContent')
        self.click('I saved the token')
        self.sensitive.append(value)
        return value


def exercise(ctx, args):
    root, command, http, portal, admin, maintainer, browser = ctx
    ui = UI(browser,portal,root,args.screenshots,command[0])
    alex = secrets.token_urlsafe(18)
    fresh = secrets.token_urlsafe(18)
    log = root/'server.log'
    with server(command,log,portal):
        access_checks(portal,http)
        ui.enter()
        ui.screenshot('entry-mobile',375)
        ui.screenshot('entry-desktop')
        ui.login('admin',secrets.token_urlsafe(18),failure=True)
        ui.login('admin',admin)
        ui.click('Link maintainer')
        ui.field('maintainer','OWNER-MNT')
        ui.scope()
        ui.challenge('admin',admin,maintainer)
        browser.wait('document.getElementById("content").textContent.includes("OWNER-MNT")')
        ui.screenshot('linked')
        ui.click('Edit object')
        ui.field('object_text', 'person: Portal Test\naddress: Example Street\nphone: +1 202 555 0100\n'
                 'e-mail: test@example.invalid\nnic-hdl: ID7-TEST\nmnt-by: OWNER-MNT\nsource: TEST\n')
        ui.click('Review change')
        ui.challenge('admin',admin)
        browser.wait('document.getElementById("status").textContent.includes("Registry change committed")')
        def notification():
            limit = time.monotonic()+12
            while not list((root/'notices').glob('*.json')):
                if time.monotonic() > limit:
                    raise RuntimeError('authority notification missing')
                time.sleep(.1)
            [notice] = deliver(command[0], root/'notices')
            assert notice['To'] == 'registry@example.invalid'
            assert maintainer not in str(notice) and 'Example Street' not in str(notice)
        notification()
        # One running authority and the same object across the browser, Maildir,
        # SMTP and subsequent scoped HTTP requests.
        from email.utils import formatdate
        incoming = root/'inbox/tmp/change'
        incoming.write_text(f'From: user@example.invalid\nTo: updates@example.invalid\nDate: {formatdate(usegmt=True)}\n'
            'Subject: Change\nMessage-ID: <editor-change@example.invalid>\n'
            'MIME-Version: 1.0\nContent-Type: text/plain; charset=utf-8\n\n'
            'person: Portal Test\naddress: Updated Street\nphone: +1 202 555 0100\n'
            'e-mail: test@example.invalid\nnic-hdl: ID7-TEST\nmnt-by: OWNER-MNT\nsource: TEST\n'
            f'password: {maintainer}\n')
        incoming.chmod(0o600)
        incoming.rename(root/'inbox/new/change')
        notification()
        print('PASS browser to Maildir edit with separate private SMTP notifications',flush=True)
        owner = ui.token('admin',admin)
        submit(http,owner,7,False)
        print('PASS signed portal create and duplicate refusal under create-only grant',flush=True)
        submit(http,owner,1,True)
        ui.click('Tokens')
        ui.click('Revoke token')
        ui.challenge('admin',admin)
        browser.wait('document.getElementById("content").textContent.includes("No active tokens")')
        submit(http,owner,2,False)
        print('PASS external signing, maintainer proof, live API credential and immediate revocation',flush=True)
        ui.click('Operators')
        ui.click('Invite operator')
        ui.field('user','alex')
        ui.field('email','alex@example.invalid')
        ui.click('Prepare challenge')
        ui.challenge('admin',admin)
        invite=ui.mail('alex@example.invalid')
        ui.logout()
        ui.click('Join')
        browser.js('document.getElementById("invite-type").value="mail"')
        ui.field('username','alex')
        ui.field('public-key',(root/'alex.pub').read_text())
        ui.click('Prepare challenge')
        ui.challenge('alex',secret=alex,code=invite)
        browser.wait('document.getElementById("status").textContent.startsWith("Changes saved")')
        ui.login('admin',admin)
        ui.click('Delegate')
        ui.field('user','alex')
        ui.scope()
        ui.challenge('admin',admin)
        browser.wait('document.getElementById("content").textContent.includes("Delegated to alex")')
        ui.logout()
        ui.login('alex',alex)
        assert not browser.js('document.getElementById("tabs").textContent.includes("Operators")')
        ui.screenshot('delegated-mobile',390)
        child=ui.token('alex',alex)
        submit(http,child,2,True)
        print('PASS private SMTP handoff, duplicate suppression, invitation, mailbox verification, delegated scope and child authorization',flush=True)
    # All server sessions are lost across restart. This also starts a fresh
    # mail quota window to avoid waiting for the one-minute resend interval.
    with server(command,log,portal):
        ui.enter()
        ui.click('Recover')
        ui.field('username','alex')
        ui.click('Prepare challenge')
        ui.challenge('alex',secret=fresh,code=ui.mail('alex@example.invalid'))
        browser.wait('document.getElementById("status").textContent.startsWith("Changes saved")')
        ui.login('alex',alex,failure=True)
        ui.login('alex',fresh)
        browser.wait('document.getElementById("content").textContent.includes("No linked maintainers")')
        submit(http,child,3,False)
        ui.logout()
        print('PASS restart, recovery with original signing key, password replacement and cascade revocation',flush=True)
    acl=(root/'acl/accounts-v1.json').read_text()
    for value in [admin,maintainer,alex,fresh,*ui.sensitive]:
        assert value not in log.read_text() and value not in acl
    print('PASS no plaintext credentials or verification secrets in ACL or service logs',flush=True)


def exercise_key(ctx, args):
    """A separate authority with no mail worker or external identity provider."""
    root, command, http, portal, admin, maintainer, browser = ctx
    command = command[:command.index('--mail-source')]
    ui = UI(browser,portal,root,args.screenshots,command[0])
    password = secrets.token_urlsafe(20)
    record = ('person: Operator Example\naddress: Initial Street\nphone: +1 202 555 0100\n'
              'e-mail: test@example.invalid\nnic-hdl: ID77-TEST\nmnt-by: OWNER-MNT\nsource: TEST\n')
    def scope():
        browser.wait('Boolean(document.getElementById("days"))')
        for name, value in [('operations','create'), ('operations','modify'), ('operations','delete'), ('classes','person')]:
            browser.js('document.querySelector('+json.dumps(f'input[name="{name}"][value="{value}"]')+').click()')
        ui.click('Review scope')
    def operation(op):
        ui.click('Edit object')
        ui.field('action',op)
        browser.js('document.getElementById("action").dispatchEvent(new Event("change"))')
        if op != 'create':
            ui.field('lookup-key','ID77-TEST')
            ui.click('Load object')
            browser.wait('document.getElementById("object_text").value.includes("ID77-TEST")')
            return browser.js('document.getElementById("object_text").value')
    def commit():
        ui.click('Review change')
        ui.challenge('alex',password)
        browser.wait('document.getElementById("status").textContent.includes("Registry change committed")')
    log = root/'no-mail.log'
    with server(command,log,portal):
        ui.enter()
        ui.login('admin',admin)
        ui.click('Operators')
        ui.click('Invite by key')
        ui.field('user','alex')
        ui.field('recipient-key',(root/'alex.pub').read_text())
        ui.click('Review invitation')
        ui.challenge('admin',admin)
        browser.wait('document.getElementById("content").textContent.includes("Approved key")')
        ui.logout()
        ui.click('Join')
        ui.field('username','alex')
        ui.field('public-key',(root/'alex.pub').read_text())
        ui.click('Prepare challenge')
        ui.challenge('alex',secret=password)
        browser.wait('document.getElementById("status").textContent.startsWith("Changes saved")')
        ui.login('alex',password)
        browser.wait('document.getElementById("content").textContent.includes("No linked maintainers")')
        ui.logout()
        ui.login('admin',admin)
        ui.click('Link maintainer')
        ui.field('maintainer','OWNER-MNT')
        scope()
        ui.challenge('admin',admin,maintainer)
        ui.click('Delegate')
        ui.field('user','alex')
        scope()
        ui.challenge('admin',admin)
        browser.wait('document.getElementById("content").textContent.includes("Delegated to alex")')
        ui.logout()
        ui.login('alex',password)
        operation('create')
        ui.field('object_text',record)
        commit()
        print('PASS key invitation, no mailbox, least privilege, delegation and signed create',flush=True)
    with server(command,log,portal):
        ui.enter()
        ui.login('alex',password)
        token=ui.token('alex',password)
        text=operation('modify')
        assert 'Initial Street' in text
        submit(http,token,78,True)
        ui.click('Review change')
        browser.wait('document.getElementById("modal-status").classList.contains("error")')
        assert not browser.js('Boolean(document.getElementById("challenge"))')
        ui.click('Close')
        text=operation('modify')
        assert 'Initial Street' in text
        ui.screenshot('editor-modify',390)
        ui.field('object_text',text.replace('Initial Street','Updated Street'))
        commit()
        text=operation('delete')
        assert 'Updated Street' in text and browser.js('document.getElementById("object_text").readOnly')
        assert browser.js('["action","lookup-key","lookup-class"].every(id=>document.getElementById(id).disabled)')
        ui.click('Clear record')
        assert browser.js('!document.getElementById("object_text").value')
        ui.field('lookup-key','NOT-FOUND')
        ui.click('Load object')
        browser.wait('document.getElementById("modal-status").classList.contains("error")')
        assert browser.js('!document.getElementById("object_text").value && !document.getElementById("challenge")')
        ui.field('lookup-key','ID77-TEST')
        ui.click('Load object')
        browser.wait('document.getElementById("object_text").value.includes("Updated Street")')
        commit()
        operation('create')
        ui.field('object_text',record)
        ui.click('Review change')
        ui.challenge('alex',password,failure=True)
        ui.logout()
        ui.login('admin',admin)
        ui.click('Revoke')
        ui.challenge('admin',admin)
        ui.logout()
        ui.login('alex',password)
        browser.wait('document.getElementById("content").textContent.includes("No linked maintainers")')
        ui.logout()
        submit(http,token,79,False)
    assert not list((root/'mail').iterdir()) and not list((root/'notices').iterdir())
    assert all(v not in log.read_text() for v in (password,admin,maintainer))
    print('PASS restart, scoped lookup, stale edit refusal, modify, delete, protected-name denial and revocation without email',flush=True)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary',type=Path,required=True)
    parser.add_argument('--browser',default='chromium')
    parser.add_argument('--screenshots',type=Path,help='New private directory for synthetic layouts')
    parser.add_argument('--key-only',action='store_true',help='Run the key-only scenario without mail')
    args=parser.parse_args()
    if args.screenshots:
        args.screenshots.mkdir(mode=0o700)
    for scenario in ([exercise_key] if args.key_only else [exercise_key,exercise]):
        with tempfile.TemporaryDirectory(prefix='rirrd-operator-') as tmp:
            root=Path(tmp)
            admin,maintainer=secrets.token_urlsafe(18),secrets.token_urlsafe(18)
            command,http,portal=fixture(root,args.binary.resolve(strict=True),admin,maintainer)
            browser=Browser(args.browser,str(root/'profile'),['--disable-sync','--disable-extensions',
                '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1'])
            try:
                scenario((root,command,http,portal,admin,maintainer,browser),args)
            finally:
                browser.close()


if __name__=='__main__':
    main()
