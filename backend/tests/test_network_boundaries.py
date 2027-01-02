"""
Where a scan may connect: the regression matrix for net_guard and every module
that relies on it.

These tests send real HTTP through the guard, but only to a server on this
machine. DNS answers come from a table, and the socket layer is replaced: it
writes down the address that the code wanted and connects to the local server
instead. So "was a private address contacted?" is checked directly, and nothing
leaves the machine.

Run with:
    cd backend && python3 -m pytest tests/test_network_boundaries.py -v
"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import MagicMock, patch

import pytest
import requests

import net_guard
from net_guard import SsrfBlocked
from tasks.base_task import mount_retry_adapter, resolve_target_url

TARGET = 'target.example'
TARGET_IP = '93.184.216.34'
OTHER_IP = '1.1.1.1'
METADATA_IP = '169.254.169.254'


class Network:
    """A tiny fake internet: DNS answers, web pages, and a log of connections."""

    def __init__(self, port):
        self.port = port
        self.dns = {TARGET: [[TARGET_IP]]}   # name -> answers, the last one repeats
        self.pages = {}                      # path -> (status, headers, body), a function, or a list
        self.contacted = []                  # addresses that got a connection
        self.lookups = []
        self.requests = []                   # (Host header, path)
        self.headers = []                    # all headers of each request
        self.lock = threading.Lock()

    def getaddrinfo(self, host, *_a, **_k):
        with self.lock:
            self.lookups.append(host)
            answers = self.dns.get(host)
            if answers is None:
                raise socket.gaierror('Name or service not known')
            answer = answers.pop(0) if len(answers) > 1 else answers[0]
        if isinstance(answer, Exception):
            raise answer
        return [(0, 0, 0, '', (ip, 0)) for ip in answer]

    def connect(self, address, *_a, **_k):
        self.contacted.append(address[0])
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(5)
        sock.connect(('127.0.0.1', self.port))
        return sock

    def redirect(self, path, location, status=302):
        self.pages[path] = (status, {'Location': location}, '')


@pytest.fixture
def net():
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            net.requests.append((self.headers['Host'], self.path))
            net.headers.append(self.headers)
            page = net.pages.get(self.path.split('?')[0], (200, {}, 'hello'))
            if isinstance(page, list):
                page = page.pop(0) if len(page) > 1 else page[0]
            if callable(page):
                page = page()
            status, headers, body = page
            self.send_response(status)
            for k, v in headers.items():
                self.send_header(k, v)
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body.encode())

        do_POST = do_GET

        def log_message(self, *_a):
            pass

    server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    net = Network(server.server_port)
    threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
    with patch('socket.getaddrinfo', net.getaddrinfo), \
         patch('urllib3.util.connection.create_connection', net.connect):
        yield net
    server.shutdown()
    server.server_close()


# ---------------------------------------------------------------------------
# Addresses
# ---------------------------------------------------------------------------

@pytest.mark.parametrize('ip', [
    '0.0.0.0', '224.0.0.1', '240.0.0.1', '192.0.0.8',
    'fc00::1', 'fe80::1%eth0', 'ff02::1', '::', '::10.0.0.1',
    'fec0::1',                  # deprecated site-local range
    '2002:a00:1::',             # 6to4 around 10.0.0.1
    '2002:808:808::',           # 6to4 is blocked as a whole, this is 8.8.8.8
    '64:ff9b::a9fe:a9fe',       # NAT64 around the metadata address
    '2001:0:4136:e378:8000:63bf:3fff:fdd2',   # Teredo
])
def test_address_is_blocked_as_literal_and_from_dns(net, ip):
    with pytest.raises(SsrfBlocked):
        net_guard.resolve_public_ips(ip)
    net.dns['name.example'] = [[ip]]
    with pytest.raises(SsrfBlocked):
        net_guard.resolve_public_ips('name.example')


def test_literal_is_judged_without_dns(net):
    # SsrfBlocked is a ValueError, which once made a blocked literal look like a
    # name and sent it on to DNS.
    with pytest.raises(SsrfBlocked, match='is a non-public address'):
        net_guard.resolve_public_ips('10.0.0.5')
    assert net_guard.resolve_public_ips('8.8.8.8') == ['8.8.8.8']
    assert net.lookups == []


@pytest.mark.parametrize('failure', [
    socket.gaierror('Name or service not known'),
    OSError('resolver is gone'),
    UnicodeError('label empty or too long'),
    [],                         # an answer without addresses
])
def test_failed_lookup_is_blocked(net, failure):
    net.dns['broken.example'] = [failure]
    with pytest.raises(SsrfBlocked):
        net_guard.guarded_get('http://broken.example/')
    assert net.contacted == []


# ---------------------------------------------------------------------------
# Redirects
# ---------------------------------------------------------------------------

@pytest.mark.parametrize('location', [
    'http://127.0.0.1/', 'http://10.0.0.5/admin', f'http://{METADATA_IP}/latest/meta-data/',
    'http://[::1]/', 'http://[::ffff:10.0.0.1]/', 'http://[2002:a00:1::]/',
    'http://internal.example/', '//internal.example/', 'https://internal.example/',
    'http://mixed.example/',    # one public and one private record
    'http://2130706433/',       # 127.0.0.1 as one number, which resolvers accept
    'http://nowhere.example/',
])
@pytest.mark.parametrize('status', [301, 302, 303, 307, 308])
def test_redirect_to_non_public_host_is_never_followed(net, location, status):
    net.dns.update({'internal.example': [['10.1.2.3']], '2130706433': [['127.0.0.1']],
                    'mixed.example': [[OTHER_IP, '192.168.0.9']]})
    net.redirect('/', location, status)
    with pytest.raises(SsrfBlocked):
        net_guard.guarded_get(f'http://{TARGET}/')
    assert net.contacted == [TARGET_IP]


def test_every_hop_of_a_chain_is_checked(net):
    net.dns.update({'cdn.example': [[OTHER_IP]], 'internal.example': [['10.1.2.3']]})
    net.redirect('/', 'http://cdn.example/step')
    net.redirect('/step', 'http://internal.example/')
    with pytest.raises(SsrfBlocked):
        net_guard.guarded_get(f'http://{TARGET}/')
    assert net.contacted == [TARGET_IP, OTHER_IP]


def test_redirect_to_public_host_is_followed_to_its_own_address(net):
    net.dns['cdn.example'] = [[OTHER_IP]]
    net.redirect('/', 'http://cdn.example:8080/page')
    resp = net_guard.guarded_get(f'http://{TARGET}/')
    assert resp.status_code == 200 and resp.url == 'http://cdn.example:8080/page'
    assert net.contacted == [TARGET_IP, OTHER_IP]
    # The port belongs in Host, unless it is the scheme's own.
    assert net.requests == [(TARGET, '/'), ('cdn.example:8080', '/page')]


def test_unfollowed_redirect_contacts_only_the_target(net):
    net.redirect('/', f'http://{METADATA_IP}/')
    resp = net_guard.guarded_get(f'http://{TARGET}/', allow_redirects=False)
    assert resp.status_code == 302
    assert net.contacted == [TARGET_IP]


def test_redirect_loop_ends(net):
    net.redirect('/', '/')
    with pytest.raises(requests.exceptions.TooManyRedirects):
        net_guard.guarded_get(f'http://{TARGET}/')
    assert set(net.contacted) == {TARGET_IP}


# ---------------------------------------------------------------------------
# DNS that changes
# ---------------------------------------------------------------------------

def test_rebinding_during_a_redirect_keeps_the_first_address(net):
    net.dns[TARGET] = [[TARGET_IP], ['10.0.0.1']]
    net.redirect('/', f'http://{TARGET}/next')
    assert net_guard.guarded_get(f'http://{TARGET}/').status_code == 200
    assert set(net.contacted) == {TARGET_IP}
    assert net.lookups == [TARGET]


def test_rebinding_between_requests_is_blocked(net):
    net.dns[TARGET] = [[TARGET_IP], ['10.0.0.1']]
    net_guard.guarded_get(f'http://{TARGET}/')
    with pytest.raises(SsrfBlocked):
        net_guard.guarded_get(f'http://{TARGET}/')
    assert net.contacted == [TARGET_IP]


def test_closed_session_looks_the_name_up_again(net):
    net.dns[TARGET] = [[TARGET_IP], [OTHER_IP]]
    session = net_guard.pin_session(requests.Session())
    session.get(f'http://{TARGET}/')
    session.close()
    session.get(f'http://{TARGET}/')
    assert net.contacted == [TARGET_IP, OTHER_IP]


# ---------------------------------------------------------------------------
# Retries
# ---------------------------------------------------------------------------

def test_guard_keeps_the_retries_of_a_session(net):
    # Retry-After comes from the target, so it must not set the pace.
    net.pages['/'] = [(429, {'Retry-After': '3600'}, ''), (200, {}, 'ok')]
    session = mount_retry_adapter(requests.Session(), backoff_factor=0)
    with patch('time.sleep') as sleep:
        resp = net_guard.guarded_request('get', f'http://{TARGET}/', session=session)
    assert resp.text == 'ok'
    assert sum(c.args[0] for c in sleep.call_args_list) < 5
    assert set(net.contacted) == {TARGET_IP} and net.lookups == [TARGET]


def test_only_throttling_is_retried(net):
    session = mount_retry_adapter(requests.Session())
    with patch('urllib3.util.connection.create_connection', side_effect=ConnectionRefusedError) as connect:
        with pytest.raises(requests.exceptions.ConnectionError):
            net_guard.guarded_request('get', f'http://{TARGET}/', session=session)
    assert connect.call_count == 1


# ---------------------------------------------------------------------------
# tasks/base_task.py: the URL that external tools get
# ---------------------------------------------------------------------------

def test_target_that_turned_private_is_not_handed_out(net):
    net.dns[TARGET] = [['10.0.0.1']]
    with pytest.raises(SsrfBlocked):
        resolve_target_url(TARGET)
    assert net.contacted == []


def test_public_target_that_redirects_inside_is_still_handed_out(net):
    net.redirect('/', f'http://{METADATA_IP}/')
    assert resolve_target_url(TARGET) == f'https://{TARGET}'   # its own name, never the redirect's
    assert set(net.contacted) == {TARGET_IP}


@pytest.mark.parametrize('module, runs', [
    ('nuclei', 'tasks.nuclei_scan.subprocess.run'),
    ('enumeration', 'tasks.enumeration.subprocess.run'),
    ('tech_fingerprint', 'tasks.tech_fingerprint.subprocess.run'),
    ('webscan', 'tasks.webscan.subprocess.run'),
])
def test_no_tool_starts_when_dns_changes_after_dispatch(net, module, runs):
    from tasks import dispatch
    net.dns[TARGET] = [[TARGET_IP], ['10.0.0.1']]   # public for dispatch, private after it
    with patch.object(dispatch.settings, 'SCANNER_BACKEND', 'local'), \
         patch.object(dispatch, '_get_auth', return_value=None), patch(runs) as run:
        envelope = dispatch.dispatch_scan(module, 'scan-1', TARGET)
    run.assert_not_called()
    assert envelope['status'] == 'failed' and 'SsrfBlocked' in envelope['error']
    assert net.contacted == []


@pytest.mark.parametrize('module', ['recon', 'webscan', 'ssl_tls', 'headers', 'owasp',
                                    'tech_fingerprint', 'nuclei', 'enumeration'])
@pytest.mark.parametrize('backend', ['local', 'modal'])
def test_dispatch_never_starts_a_module_for_a_private_target(net, module, backend):
    from tasks import dispatch
    net.dns[TARGET] = [['10.0.0.1']]
    with patch.object(dispatch.settings, 'SCANNER_BACKEND', backend), \
         patch.object(dispatch, '_get_auth', return_value=None), \
         patch.object(dispatch, '_pure_fn') as local, patch.object(dispatch, '_run_modal') as modal:
        envelope = dispatch.dispatch_scan(module, 'scan-1', TARGET)
    local.assert_not_called()
    modal.assert_not_called()
    assert envelope['status'] == 'failed' and envelope['findings'] == []


# ---------------------------------------------------------------------------
# One blocked redirect must not cost a module its other probes
# ---------------------------------------------------------------------------

def test_owasp_goes_on_after_a_blocked_redirect(net):
    from tasks.owasp import test_error_disclosure as error_disclosure
    net.pages['/'] = [(302, {'Location': f'http://{METADATA_IP}/'}, ''),
                      (200, {}, 'Traceback (most recent call last):')]
    findings = error_disclosure(requests.Session(), f'http://{TARGET}/', TARGET)
    assert [f['type'] for f in findings] == ['error_disclosure']
    assert set(net.contacted) == {TARGET_IP}


def test_owasp_login_that_redirects_inside_is_reported(net):
    from tasks.owasp import _make_session
    net.redirect('/login', f'http://{METADATA_IP}/')
    session = _make_session({'login_url': f'http://{TARGET}/login', 'login_type': 'form',
                             'username': 'u', 'password': 'p',
                             'username_field': 'user', 'password_field': 'pass'})
    assert session.login_result['outcome'] == 'error'
    assert set(net.contacted) == {TARGET_IP}


def test_enumeration_login_check_survives_a_blocked_redirect(net):
    from tasks.enumeration import _check_login_form
    net.redirect('/admin', 'http://10.0.0.5/')
    assert _check_login_form(f'http://{TARGET}', 'admin') is False
    assert set(net.contacted) == {TARGET_IP}


# ---------------------------------------------------------------------------
# analysis/verifier.py: requests that repeat what a module sent
# ---------------------------------------------------------------------------

URL = f'http://{TARGET}/files'
FINDINGS = [
    ('open_redirect', {'url': URL, 'param': 'next', 'payload': 'https://elsewhere.example'}),
    ('path_traversal', {'url': URL, 'param': 'file', 'payload': '../../etc/passwd'}),
    ('exposed_sensitive_file', {'url': URL, 'filename': '.env'}),
    ('nikto_finding', {'url': URL}),
    ('sqli_time_based', {'url': URL, 'param': 'id', 'payload': '1', 'expected_delay_seconds': 1}),
    ('reflected_xss', {'url': URL, 'params': {'q': 'x'}, 'marker': 'M'}),
]


def _verify(type_, target, session=None):
    from analysis.verifier import verify_findings
    finding = {'type': type_, 'verifiable': True, 'confidence': 'probable', 'verification_target': target}
    with patch('analysis.verifier.sync_playwright') as playwright:
        assert verify_findings([finding], session=session) == [finding]   # demoted, never dropped
    return finding, playwright


@pytest.mark.parametrize('type_, target', FINDINGS, ids=[t for t, _ in FINDINGS])
@pytest.mark.parametrize('logged_in', [False, True])
def test_verifier_never_contacts_a_target_that_turned_private(net, type_, target, logged_in):
    net.dns[TARGET] = [['10.0.0.1']]
    finding, playwright = _verify(type_, target, mount_retry_adapter(requests.Session()) if logged_in else None)
    assert finding['confidence'] == 'unverified' and 'non-public' in finding['verification_note']
    assert net.contacted == []
    playwright.assert_not_called()


def test_verifier_does_not_follow_a_redirect_inside(net):
    # What the redirect leads to looks like proof, so following it would also
    # confirm a finding from the wrong host.
    net.redirect('/files', f'http://{METADATA_IP}/listing')
    net.pages['/listing'] = (200, {}, 'Index of /')
    finding, _ = _verify('nikto_finding', {'url': URL})
    assert finding['confidence'] == 'unverified'
    assert net.contacted == [TARGET_IP]


def test_verifier_still_confirms_and_looks_up_each_scan_again(net):
    net.dns[TARGET] = [[TARGET_IP], [OTHER_IP]]   # the target moved between two scans
    net.pages['/files'] = (200, {}, 'Index of /')
    for _ in range(2):
        finding, _ = _verify('nikto_finding', {'url': URL})
        assert finding['confidence'] == 'confirmed'
    assert net.contacted == [TARGET_IP, OTHER_IP]


@pytest.mark.parametrize('ip, address', [(TARGET_IP, TARGET_IP), ('2606:4700::1111', '[2606:4700::1111]')])
def test_xss_browser_can_reach_only_the_checked_address(net, ip, address):
    net.dns[TARGET] = [[ip]]
    _, playwright = _verify('reflected_xss', dict(FINDINGS)['reflected_xss'])
    launch = playwright.return_value.__enter__.return_value.chromium.launch
    assert f'--host-resolver-rules=MAP {TARGET}:80 {address}, MAP * ~NOTFOUND' in launch.call_args.kwargs['args']


def test_overlapping_runs_do_not_share_a_session(net):
    # The production worker runs scans in threads. Here one run starts and ends
    # while another one is between its two requests.
    from analysis.verifier import verify_findings
    net.dns[TARGET] = [[TARGET_IP], [OTHER_IP], ['10.0.0.1']]   # a third lookup would be blocked
    started, other_is_done = threading.Event(), threading.Event()

    def first_page():
        started.set()
        assert other_is_done.wait(10)
        return 200, {'Set-Cookie': 'seen=first-run'}, 'Index of /'

    listing = (200, {'Set-Cookie': 'seen=other-run'}, 'Index of /')
    net.pages.update({'/first/1': first_page, '/first/2': listing, '/other': listing})

    def findings(*paths):
        return [{'type': 'nikto_finding', 'verifiable': True,
                 'verification_target': {'url': f'http://{TARGET}{path}'}} for path in paths]

    first, other = findings('/first/1', '/first/2'), findings('/other')
    thread = threading.Thread(target=verify_findings, args=(first,))
    thread.start()
    try:
        assert started.wait(10)
        verify_findings(other)
    finally:
        other_is_done.set()
        thread.join(10)

    assert [f['confidence'] for f in first + other] == ['confirmed'] * 3
    assert [path for _, path in net.requests] == ['/first/1', '/other', '/first/2']
    assert net.contacted == [TARGET_IP, OTHER_IP, TARGET_IP]    # each run kept its own address
    assert [h['Cookie'] for h in net.headers] == [None, None, 'seen=first-run']


# ---------------------------------------------------------------------------
# analysis/verifier.py: the headless browser, for real
# ---------------------------------------------------------------------------

@pytest.fixture
def browser_net(net):
    """`net` for real Chromium. The target's checked address is this machine, and
    `net.elsewhere` is the port of a second server, which writes down the path and
    headers of every request that gets there in `net.reached`."""
    from playwright.sync_api import Error, sync_playwright
    try:
        with sync_playwright() as p:
            p.chromium.launch().close()
    except Error:
        if os.environ.get('CI'):   # never skip these there
            raise
        pytest.skip('needs: playwright install chromium')

    reached, arrived = [], threading.Event()

    class Elsewhere(BaseHTTPRequestHandler):
        def do_GET(self):
            reached.append((self.path, self.headers))
            self.send_response(200)
            self.send_header('Access-Control-Allow-Origin', '*')
            self.end_headers()
            arrived.set()

        do_POST = do_OPTIONS = do_GET

        def log_message(self, *_a):
            pass

    server = ThreadingHTTPServer(('127.0.0.1', 0), Elsewhere)
    threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
    net.elsewhere, net.reached, net.arrived = server.server_port, reached, arrived
    with patch('net_guard.resolve_public_ips', return_value=['127.0.0.1']):
        yield net
    server.shutdown()
    server.server_close()


def _logged_in_session():
    session = mount_retry_adapter(requests.Session())
    session.headers['Authorization'] = 'Bearer secret-token'
    session.cookies.set('sid', 'secret-cookie', domain=TARGET)
    session.cookies.set('sso', 'not-for-the-target', domain='login.example')
    session.cookies.set('tls', 'https-only', domain=TARGET, secure=True)
    return session


def _check_xss(net, session=None):
    """Run the re-check in real Chromium and return the finding."""
    from analysis.verifier import verify_findings
    finding = {'type': 'reflected_xss', 'verifiable': True, 'verification_target': {
        'url': f'http://{TARGET}:{net.port}/page', 'params': {'q': 'x'}, 'marker': 'M'}}
    verify_findings([finding], session=session)
    assert 'failed' not in finding['verification_note'], finding['verification_note']
    return finding


# Other origins: another port of the target, and names and addresses that all
# lead to this machine unless the browser is stopped.
ELSEWHERE = [f'http://{TARGET}:%d', 'http://127.0.0.1:%d', 'http://localhost:%d', 'http://other.localhost:%d']

# A page's ways to send a request to origin %(o)s. /away redirects there.
TRIES = """
    new Image().src = '%(o)s/image';
    fetch('%(o)s/fetch', {mode: 'no-cors', credentials: 'include'}).catch(() => {});
    navigator.sendBeacon('%(o)s/beacon', 'x');
    window.open('%(o)s/popup');
    document.body.append(Object.assign(document.createElement('iframe'), {src: '%(o)s/frame'}));
    document.body.append(Object.assign(document.createElement('img'), {src: '/away?%(o)s'}));
    try { new WebSocket('%(o)s/socket'.replace('http', 'ws')); } catch (e) {}
    """


@pytest.mark.parametrize('logged_in', [False, True])
def test_xss_browser_keeps_requests_and_credentials_in_the_origin(browser_net, logged_in):
    net = browser_net
    tries = ''.join(TRIES % {'o': o % net.elsewhere} for o in ELSEWHERE)
    net.pages['/page'] = (200, {'Content-Type': 'text/html'},
                          f"<body><script>{tries} fetch('/api'); alert('M')</script>")
    net.pages['/away'] = [(302, {'Location': o % net.elsewhere + '/redirected'}, '') for o in ELSEWHERE]

    assert _check_xss(net, _logged_in_session() if logged_in else None)['confidence'] == 'confirmed'
    assert net.reached == []

    paths = [path.split('?')[0] for _, path in net.requests]
    assert {'/page', '/api', '/away'} <= set(paths)
    for path, headers in zip(paths, net.headers):
        assert headers['Authorization'] == ('Bearer secret-token' if logged_in else None), path
        assert headers['Cookie'] == ('sid=secret-cookie' if logged_in else None), path


@pytest.mark.parametrize('opened_by', ['page', 'popup'])
@pytest.mark.parametrize('protected', [True, False])
def test_xss_browser_blocks_another_port_of_the_target(browser_net, opened_by, protected):
    # Cookies have no port, so the browser would send the login cookie to any port
    # of the target. Only blocking the request keeps it in. With the protection off,
    # every try must arrive, or the protected case would prove nothing.
    from contextlib import ExitStack
    from playwright.sync_api import BrowserType
    net, other = browser_net, f'http://{TARGET}:{browser_net.elsewhere}'
    html = {'Content-Type': 'text/html'}
    tries = TRIES % {'o': other}
    expected = {'/image', '/fetch', '/beacon', '/popup', '/frame', '/redirected', '/socket'}

    last_try = '/away' if opened_by == 'page' else '/tried'

    def tries_are_over():
        if protected:
            return any(path.startswith(last_try) for _, path in net.requests)
        return expected <= {path for path, _ in net.reached}

    def wait_for_tries():
        # Keeps the page loading until the tries are over.
        end = time.monotonic() + 10
        while time.monotonic() < end and not tries_are_over():
            time.sleep(0.02)
        time.sleep(0.5)   # a request that gets out may still be on its way
        return 200, {}, ''

    net.pages.update({
        '/page': (200, html, '<body><script>%s alert("M")</script><img src="/wait">' % (
            tries if opened_by == 'page' else "window.open('/opened');")),
        '/opened': (200, html, f"<body><script>{tries} fetch('/tried')</script>"),
        '/away': (302, {'Location': f'{other}/redirected'}, ''),
        '/wait': wait_for_tries,
    })

    launch = BrowserType.launch
    with ExitStack() as patches:
        if not protected:
            patches.enter_context(patch('analysis.verifier._keep_to_origin'))
            patches.enter_context(patch.object(BrowserType, 'launch', lambda self, args: launch(
                self, args=[a.replace(f'{TARGET}:{net.port}', TARGET) for a in args])))
        assert _check_xss(net, _logged_in_session())['confidence'] == 'confirmed'

    sent = {path.split('?')[0]: headers for (_, path), headers in zip(net.requests, net.headers)}
    assert sent['/page']['Cookie'] == 'sid=secret-cookie'
    assert {'/away', last_try} <= sent.keys()
    if protected:
        assert sent['/page']['Authorization'] == 'Bearer secret-token'
        assert net.reached == []
    else:
        arrived = dict(net.reached)
        assert arrived.keys() == expected
        assert arrived['/popup']['Cookie'] == 'sid=secret-cookie'


@pytest.mark.parametrize('elsewhere', ELSEWHERE)
def test_xss_browser_does_not_follow_the_page_to_another_origin(browser_net, elsewhere):
    from analysis.verifier import verify_findings
    browser_net.redirect('/page', elsewhere % browser_net.elsewhere + '/landing')
    finding = {'type': 'reflected_xss', 'verifiable': True, 'verification_target': {
        'url': f'http://{TARGET}:{browser_net.port}/page', 'params': {'q': 'x'}, 'marker': 'M'}}
    verify_findings([finding], session=_logged_in_session())
    assert finding['confidence'] == 'unverified' and 'ERR_BLOCKED_BY_CLIENT' in finding['verification_note']
    assert browser_net.reached == []


def test_xss_browser_leaves_the_finding_unverified_after_a_redirect_to_https(browser_net):
    from analysis.verifier import verify_findings
    browser_net.redirect('/page', f'https://{TARGET}/page')
    finding = {'type': 'reflected_xss', 'verifiable': True, 'verification_target': {
        'url': f'http://{TARGET}:{browser_net.port}/page', 'params': {'q': 'x'}, 'marker': 'M'}}
    assert verify_findings([finding], session=_logged_in_session()) == [finding]
    assert finding['confidence'] == 'unverified' and 'ERR_BLOCKED_BY_CLIENT' in finding['verification_note']


def test_xss_browser_stays_logged_in_after_a_redirect_in_the_origin(browser_net):
    browser_net.redirect('/page', '/final')
    browser_net.pages['/final'] = (200, {'Content-Type': 'text/html'}, "<script>alert('M')</script>")
    assert _check_xss(browser_net, _logged_in_session())['confidence'] == 'confirmed'
    assert [(h['Authorization'], h['Cookie']) for h in browser_net.headers[:2]] == [
        ('Bearer secret-token', 'sid=secret-cookie')] * 2


def test_xss_browser_credentials_stay_even_if_a_request_gets_out(browser_net):
    # Popups are stopped only by the browser-wide limit. Without it they get out,
    # and must still not take the login along.
    from playwright.sync_api import BrowserType
    launch = BrowserType.launch

    def launch_without_limit(self, args):
        assert any(', MAP * ~NOTFOUND' in a for a in args)
        return launch(self, args=[a.replace(', MAP * ~NOTFOUND', '') for a in args])

    browser_net.pages['/page'] = (200, {'Content-Type': 'text/html'}, f"""
        <script>window.open('http://localhost:{browser_net.elsewhere}/popup'); alert('M')</script>
        <img src="/wait">""")
    browser_net.pages['/wait'] = lambda: (200, {}, str(browser_net.arrived.wait(5)))
    with patch.object(BrowserType, 'launch', launch_without_limit):
        _check_xss(browser_net, _logged_in_session())
    assert browser_net.reached
    for _path, headers in browser_net.reached:
        assert headers['Authorization'] is None and headers['Cookie'] is None


@pytest.mark.parametrize('domain, secure, url, sent', [
    (TARGET, False, f'http://{TARGET}/', True),
    ('.example', False, f'http://{TARGET}/', True),
    (TARGET, True, f'https://{TARGET}/', True),
    (TARGET, True, f'http://{TARGET}/', False),
    ('example', False, f'http://{TARGET}/', False),             # set for that host only
    ('.target.example', False, 'http://eviltarget.example/', False),
    ('login.example', False, f'http://{TARGET}/', False),
])
def test_xss_browser_gets_only_cookies_of_the_target(domain, secure, url, sent):
    from analysis.verifier import _origin, _playwright_cookies_from_session
    session = requests.Session()
    session.cookies.set('sid', 'v', domain=domain, secure=secure)
    cookies = _playwright_cookies_from_session(session, _origin(url))
    assert [c['domain'] for c in cookies] == ([_origin(url)[1]] if sent else [])


def test_origin_has_scheme_host_and_port():
    from analysis.verifier import _origin
    assert _origin('https://a.example/x') == _origin('https://A.example:443/y')
    assert len({_origin(u) for u in ('https://a.example', 'http://a.example', 'https://a.example:80',
                                     'https://b.example', 'https://a.example:8443')}) == 5


# ---------------------------------------------------------------------------
# tasks/recon.py: names found during the scan
# ---------------------------------------------------------------------------

def _hosts_given_to(tool, call):
    """Run `call` and return the lines of the host list that `tool` was given."""
    given = []

    def run(cmd, **_k):
        assert cmd[0] == tool
        with open(cmd[cmd.index('-l' if tool == 'httpx' else '-list') + 1]) as f:
            given.extend(f.read().split())
        return MagicMock(stderr=b'')

    with patch('tasks.recon.subprocess.run', side_effect=run):
        call()
    return given


def test_recon_probes_only_public_subdomains(net):
    from tasks.recon import _run_httpx, _run_naabu
    names = ['db.target.example', 'gone.target.example', 'mixed.target.example', 'www.target.example']
    net.dns.update({'www.target.example': [[OTHER_IP]], 'db.target.example': [['10.0.0.7']],
                    'mixed.target.example': [[OTHER_IP, '192.168.0.9']]})
    assert _hosts_given_to('httpx', lambda: _run_httpx('scan-1', TARGET, names)) == ['www.target.example']
    live = [{'url': f'https://{n}'} for n in names]
    assert _hosts_given_to('naabu', lambda: _run_naabu('scan-1', TARGET, live)) == ['www.target.example']


def test_recon_starts_no_tool_without_a_public_subdomain(net):
    from tasks.recon import _run_httpx, _run_naabu
    net.dns['db.target.example'] = [['10.0.0.7']]
    with patch('tasks.recon.subprocess.run') as run:
        assert _run_httpx('scan-1', TARGET, ['db.target.example']) == []
        assert _run_naabu('scan-1', TARGET, [{'url': 'https://db.target.example'}]) == []
    run.assert_not_called()


def test_filter_leaves_out_names_that_take_too_long():
    release = threading.Event()

    def check(host):
        if host == 'slow.example':
            release.wait(10)

    start = time.monotonic()
    with patch('net_guard.assert_public_host', side_effect=check):
        hosts = ['b.example', 'slow.example', 'a.example', 'b.example']
        assert net_guard.filter_public_hosts(hosts, timeout=0.5) == ['b.example', 'a.example']
    release.set()
    assert time.monotonic() - start < 5
    assert net_guard.filter_public_hosts([]) == []


# ---------------------------------------------------------------------------
# tasks/webscan.py: ZAP logs in by itself
# ---------------------------------------------------------------------------

@pytest.mark.parametrize('login_url, allowed', [
    (f'http://{TARGET}/login', True),
    ('http://internal.example/login', False),
    (f'http://{METADATA_IP}/', False),
    ('not a url', False),
])
def test_zap_gets_only_a_public_login_url(net, login_url, allowed):
    from tasks.webscan import _run_zap
    net.dns['internal.example'] = [['10.1.2.3']]
    zap = MagicMock()
    zap.spider.scan.return_value = zap.ascan.scan.return_value = '1'
    zap.spider.status.return_value = zap.ascan.status.return_value = '100'
    zap.core.alerts.return_value = []
    auth = {'login_url': login_url, 'login_type': 'form', 'username': 'u', 'password': 'p',
            'username_field': 'user', 'password_field': 'pass'}
    with patch('tasks.webscan.settings') as settings, patch('tasks.webscan._wait_for_zap', return_value=True), \
         patch('tasks.webscan.ZAPv2', return_value=zap), patch('tasks.webscan._kill_zap'), \
         patch('tasks.webscan.time.sleep'):
        settings.ZAP_URL = 'http://zap:8090'
        _run_zap('scan-1', TARGET, f'http://{TARGET}', auth)
    assert zap.authentication.set_authentication_method.called is allowed
    zap.spider.scan.assert_called_once()   # the scan itself goes on without a login


# ---------------------------------------------------------------------------
# routers/verify.py: the same rules for the ownership check
# ---------------------------------------------------------------------------

@pytest.mark.parametrize('ip', ['10.0.0.1', METADATA_IP, '100.64.0.1', '198.18.0.1', '::ffff:10.0.0.1', '2002:a00:1::'])
def test_ownership_check_uses_the_same_rules(net, ip):
    from routers.verify import verify_domain_control
    net.dns[TARGET] = [[ip]]
    ok, reason = verify_domain_control(TARGET, 'http_file', 'token')
    assert not ok and 'non-public' in reason
    assert net.contacted == []


if __name__ == '__main__':
    sys.exit(pytest.main([__file__, '-v']))
