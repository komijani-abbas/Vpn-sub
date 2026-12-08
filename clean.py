#!/usr/bin/env python3
"""Fetch V2Ray subscription links, dedupe configs, test them with xray, write clean subs.
Usage: clean.py [--sources sources.txt] [--out out_dir]
"""
import base64, json, re, os, sys, subprocess, time, socket, urllib.parse, urllib.request, concurrent.futures, tempfile, shutil

HERE = os.path.dirname(os.path.abspath(__file__))
XRAY = os.environ.get('XRAY', os.path.join(HERE, 'xray'))
SCHEMES = ('vless://', 'vmess://', 'trojan://', 'ss://')
URI_RE = re.compile(r'(?:vless|vmess|trojan|ss|ssr|hysteria2|hy2|tuic)://[^\s<>"\']+')

def b64d(s):
    s = s.strip().replace('-', '+').replace('_', '/')
    s += '=' * (-len(s) % 4)
    return base64.b64decode(s).decode('utf-8', 'ignore')

def extract(text):
    uris = URI_RE.findall(text)
    if len(uris) < 3:
        try:
            dec = b64d(re.sub(r'\s+', '', text))
            uris = URI_RE.findall(dec) or uris
        except Exception:
            pass
    return uris

def q(params, k, d=''):
    v = params.get(k, [d])[0]
    return v

def parse(uri):
    """Return (key, outbound_dict or None, name)."""
    scheme = uri.split('://', 1)[0].lower()
    if scheme == 'vmess':
        try:
            j = json.loads(b64d(uri[8:].split('#')[0]))
        except Exception:
            return None
        name = j.get('ps', '')
        add, port, uid = str(j.get('add', '')), int(str(j.get('port', 0)) or 0), j.get('id', '')
        net = j.get('net', 'tcp') or 'tcp'
        key = ('vmess', add.lower(), port, uid, net, j.get('path', ''), j.get('host', ''), j.get('tls', ''), j.get('sni', ''), j.get('type', ''))
        stream = build_stream(net, j.get('tls', ''), {'path': j.get('path', ''), 'host': j.get('host', ''), 'sni': j.get('sni', ''), 'fp': j.get('fp', ''), 'alpn': j.get('alpn', ''), 'serviceName': j.get('path', ''), 'headerType': j.get('type', '')})
        ob = {'protocol': 'vmess', 'settings': {'vnext': [{'address': add, 'port': port, 'users': [{'id': uid, 'alterId': int(j.get('aid', 0) or 0), 'security': j.get('scy', 'auto') or 'auto'}]}]}, 'streamSettings': stream}
        return key, ob, name
    try:
        u = urllib.parse.urlsplit(uri)
    except Exception:
        return None
    name = urllib.parse.unquote(u.fragment)
    params = urllib.parse.parse_qs(u.query)
    try:
        host, port = u.hostname or '', u.port or 0
    except ValueError:
        return None
    if not host or not port:
        if scheme == 'ss':
            # ss://base64(method:pass@host:port)
            try:
                dec = b64d(uri[5:].split('#')[0].split('?')[0])
                m = re.match(r'(.+?):(.+)@(.+):(\d+)$', dec)
                method, pw, host, port = m.group(1), m.group(2), m.group(3), int(m.group(4))
                key = ('ss', host.lower(), port, method, pw)
                return key, {'protocol': 'shadowsocks', 'settings': {'servers': [{'address': host, 'port': port, 'method': method, 'password': pw}]}}, name
            except Exception:
                return None
        return None
    norm_q = tuple(sorted((k, tuple(v)) for k, v in params.items() if k not in ('spx',)))
    if scheme == 'ss':
        try:
            ui = urllib.parse.unquote(u.username or '')
            dec = b64d(ui) if ':' not in ui else ui
            method, pw = dec.split(':', 1)
        except Exception:
            return None
        key = ('ss', host.lower(), port, method, pw)
        if 'plugin' in params:
            return key, None, name
        return key, {'protocol': 'shadowsocks', 'settings': {'servers': [{'address': host, 'port': port, 'method': method, 'password': pw}]}}, name
    user = urllib.parse.unquote(u.username or '')
    key = (scheme, host.lower(), port, user, norm_q)
    net = q(params, 'type', 'tcp')
    sec = q(params, 'security', 'tls' if scheme == 'trojan' else 'none')
    p = {k: q(params, k) for k in ('path', 'host', 'sni', 'fp', 'alpn', 'pbk', 'sid', 'serviceName', 'headerType', 'mode')}
    stream = build_stream(net, sec, p)
    if scheme == 'vless':
        ob = {'protocol': 'vless', 'settings': {'vnext': [{'address': host, 'port': port, 'users': [{'id': user, 'encryption': q(params, 'encryption', 'none') or 'none', 'flow': q(params, 'flow')}]}]}, 'streamSettings': stream}
    elif scheme == 'trojan':
        ob = {'protocol': 'trojan', 'settings': {'servers': [{'address': host, 'port': port, 'password': user}]}, 'streamSettings': stream}
    else:
        return key, None, name
    return key, ob, name

def build_stream(net, sec, p):
    net = {'h2': 'http', 'websocket': 'ws'}.get(net, net) or 'tcp'
    s = {'network': net}
    if net == 'ws':
        s['wsSettings'] = {'path': p.get('path') or '/', 'headers': {'Host': p.get('host', '')} if p.get('host') else {}}
    elif net == 'grpc':
        s['grpcSettings'] = {'serviceName': p.get('serviceName') or p.get('path', '')}
    elif net in ('httpupgrade',):
        s['httpupgradeSettings'] = {'path': p.get('path') or '/', 'host': p.get('host', '')}
    elif net in ('xhttp', 'splithttp'):
        s['network'] = 'xhttp'
        s['xhttpSettings'] = {'path': p.get('path') or '/', 'host': p.get('host', ''), 'mode': p.get('mode') or 'auto'}
    elif net == 'http':
        s['httpSettings'] = {'path': p.get('path') or '/', 'host': [p['host']] if p.get('host') else []}
    elif net == 'tcp' and p.get('headerType') == 'http':
        s['tcpSettings'] = {'header': {'type': 'http', 'request': {'path': [p.get('path') or '/'], 'headers': {'Host': [p.get('host', '')]}}}}
    if sec == 'tls':
        t = {'serverName': p.get('sni') or p.get('host', ''), 'allowInsecure': True}
        if p.get('fp'): t['fingerprint'] = p['fp']
        if p.get('alpn'): t['alpn'] = p['alpn'].split(',')
        s['security'] = 'tls'; s['tlsSettings'] = t
    elif sec == 'reality':
        s['security'] = 'reality'
        s['realitySettings'] = {'serverName': p.get('sni', ''), 'fingerprint': p.get('fp') or 'chrome', 'publicKey': p.get('pbk', ''), 'shortId': p.get('sid', '')}
    return s

def egress_outbound():
    """This VM can only reach the internet through an HTTP CONNECT proxy; chain through it if set."""
    pu = os.environ.get('HTTPS_PROXY') or os.environ.get('https_proxy')
    if not pu: return None
    u = urllib.parse.urlsplit(pu)
    srv = {'address': socket.getaddrinfo(u.hostname, None, socket.AF_INET6)[0][4][0] if u.hostname and not u.hostname[0].isdigit() else u.hostname, 'port': u.port or 3128}
    if u.username:
        srv['users'] = [{'user': urllib.parse.unquote(u.username), 'pass': urllib.parse.unquote(u.password or '')}]
    return {'tag': 'egress', 'protocol': 'http', 'settings': {'servers': [srv]}}

def _cfg_ok(items):
    """xray -test on a socks-in/outbound config for items; True if Xray accepts it."""
    inb, outb, rules = [], [], []
    for n, (idx, ob) in enumerate(items):
        o = json.loads(json.dumps(ob)); o['tag'] = f'o{idx}'
        outb.append(o)
        inb.append({'tag': f'i{idx}', 'listen': '127.0.0.1', 'port': 10000 + n, 'protocol': 'socks', 'settings': {'udp': False}})
        rules.append({'type': 'field', 'inboundTag': [f'i{idx}'], 'outboundTag': f'o{idx}'})
    d = tempfile.mkdtemp(); path = os.path.join(d, 'c.json')
    json.dump({'log': {'loglevel': 'none'}, 'inbounds': inb, 'outbounds': outb, 'routing': {'rules': rules}}, open(path, 'w'))
    ok = subprocess.run([XRAY, 'run', '-test', '-c', path], capture_output=True).returncode == 0
    shutil.rmtree(d)
    return ok

def valid_only(items):
    """Drop configs Xray rejects, using cheap -test bisection (no running), so a batch is run once."""
    if not items or _cfg_ok(items): return items
    if len(items) == 1: return []
    m = len(items) // 2
    return valid_only(items[:m]) + valid_only(items[m:])

def test_batch(items, base_port):
    """items: list of (idx, outbound). Returns {idx: latency_ms}."""
    inb, outb, rules = [], [], []
    eg = None
    if eg: outb.append(eg)
    for n, (idx, ob) in enumerate(items):
        tag = f'o{idx}'
        o = json.loads(json.dumps(ob)); o['tag'] = tag
        if eg:
            o.setdefault('streamSettings', {}).setdefault('sockopt', {})['dialerProxy'] = 'egress'
        outb.append(o)
        inb.append({'tag': f'i{idx}', 'listen': '127.0.0.1', 'port': base_port + n, 'protocol': 'socks', 'settings': {'udp': False}})
        rules.append({'type': 'field', 'inboundTag': [f'i{idx}'], 'outboundTag': tag})
    cfg = {'log': {'loglevel': 'none'}, 'inbounds': inb, 'outbounds': outb, 'routing': {'rules': rules}}
    d = tempfile.mkdtemp()
    path = os.path.join(d, 'c.json')
    json.dump(cfg, open(path, 'w'))
    if subprocess.run([XRAY, 'run', '-test', '-c', path], capture_output=True).returncode != 0:
        shutil.rmtree(d)
        if len(items) == 1:
            return {}
        mid = len(items) // 2
        r = test_batch(items[:mid], base_port); r.update(test_batch(items[mid:], base_port + mid)); return r
    proc = subprocess.Popen([XRAY, 'run', '-c', path], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(2)
    res = {}
    def one(n_idx):
        n, idx = n_idx
        best = None
        for _ in range(2):
            r = subprocess.run(['curl', '-s', '-o', '/dev/null', '-w', '%{http_code} %{time_total}', '--max-time', '6', '--socks5-hostname', f'127.0.0.1:{base_port+n}', 'https://www.gstatic.com/generate_204'], capture_output=True, text=True)
            try:
                code, t = r.stdout.split()
                if code == '204':
                    ms = int(float(t) * 1000); best = ms if best is None else min(best, ms)
            except Exception:
                pass
            if best is None: break
        return idx, best
    with concurrent.futures.ThreadPoolExecutor(200) as ex:
        for idx, ms in ex.map(one, [(n, idx) for n, (idx, _) in enumerate(items)]):
            if ms is not None: res[idx] = ms
    proc.terminate(); proc.wait()
    shutil.rmtree(d)
    return res

SPEED_URL = 'https://speed.cloudflare.com/__down?bytes=4000000'

SPEED_URLS = [SPEED_URL, 'http://cachefly.cachefly.net/10mb.test', 'https://proof.ovh.net/files/10Mb.dat']

def _speed_chunk(items, base_port):
    inb, outb, rules = [], [], []
    for n, (idx, ob) in enumerate(items):
        o = json.loads(json.dumps(ob)); o['tag'] = f'o{idx}'
        outb.append(o)
        inb.append({'tag': f'i{idx}', 'listen': '127.0.0.1', 'port': base_port + n, 'protocol': 'socks', 'settings': {'udp': False}})
        rules.append({'type': 'field', 'inboundTag': [f'i{idx}'], 'outboundTag': f'o{idx}'})
    cfg = {'log': {'loglevel': 'none'}, 'inbounds': inb, 'outbounds': outb, 'routing': {'rules': rules}}
    d = tempfile.mkdtemp(); path = os.path.join(d, 'c.json'); json.dump(cfg, open(path, 'w'))
    if subprocess.run([XRAY, 'run', '-test', '-c', path], capture_output=True).returncode != 0:
        shutil.rmtree(d)
        if len(items) == 1: return {}
        mid = len(items) // 2
        r = _speed_chunk(items[:mid], base_port); r.update(_speed_chunk(items[mid:], base_port + mid)); return r
    proc = subprocess.Popen([XRAY, 'run', '-c', path], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(3)
    def one(n_idx):
        n, idx = n_idx
        for url in SPEED_URLS:  # fall back if one test server refuses / rate-limits
            r = subprocess.run(['curl', '-s', '-L', '-o', '/dev/null', '-w', '%{http_code} %{size_download} %{time_total}', '--max-time', '10', '--socks5-hostname', f'127.0.0.1:{base_port+n}', url], capture_output=True, text=True)
            try:
                code, size, t = r.stdout.split(); size, t = float(size), float(t)
                if size >= 200000 and t > 0:
                    return idx, round(size * 8 / t / 1e6, 1)
                if code.startswith('2') and size > 0:
                    return idx, round(size * 8 / t / 1e6, 1) if t > 0 else None
            except Exception:
                pass
        return idx, None
    res = {}
    with concurrent.futures.ThreadPoolExecutor(10) as ex:
        for idx, mb in ex.map(one, [(n, idx) for n, (idx, _) in enumerate(items)]):
            if mb is not None: res[idx] = mb
    proc.terminate(); proc.wait(); shutil.rmtree(d)
    return res

def speed_batch(items, base_port, deadline=None):
    """items: list of (idx, outbound). Returns {idx: Mbps}. Chunks of 50 (one bad config can't sink all),
    3 chunks in parallel; chunks not started before the deadline are skipped."""
    res = {}
    chunks = [(items[k:k+50], base_port + k) for k in range(0, len(items), 50)]
    def run(c):
        if deadline and time.time() > deadline: return {}
        return _speed_chunk(*c)
    with concurrent.futures.ThreadPoolExecutor(3) as ex:
        for r in ex.map(run, chunks): res.update(r)
    return res

def resilience(ob):
    """0 = REALITY, 1 = TLS over ws/grpc/httpupgrade/xhttp (CDN-style), 2 = other TLS, 3 = shadowsocks, None = unencrypted vless/vmess."""
    st = ob.get('streamSettings') or {}
    sec, net = st.get('security'), st.get('network', 'tcp')
    if ob.get('protocol') == 'shadowsocks': return 3
    if sec == 'reality': return 0
    if sec == 'tls': return 1 if net in ('ws', 'grpc', 'httpupgrade', 'xhttp', 'http') else 2
    return None

def server_of(ob):
    st = ob.get('settings', {})
    srv = (st.get('vnext') or st.get('servers') or [{}])[0]
    return str(srv.get('address', '')).lower()

CH_NODES = ['ir%d.node.check-host.net' % i for i in range(1, 9)]

def port_of(ob):
    st = ob.get('settings', {})
    srv = (st.get('vnext') or st.get('servers') or [{}])[0]
    return srv.get('port')

def iran_reach(targets, deadline=None):
    """TCP-connect each host:port from check-host.net nodes inside Iran.
    Returns {target: number_of_iran_nodes_that_connected} or None if the API is unusable.
    Submissions are spaced (rate limit); targets not submitted before the deadline are skipped."""
    def get(url):
        req = urllib.request.Request(url, headers={'Accept': 'application/json', 'User-Agent': 'Vpn-sub'})
        return json.loads(urllib.request.urlopen(req, timeout=30).read().decode())
    nodes = '&'.join('node=' + n for n in CH_NODES)
    ids, fails, streak = {}, 0, 0
    for t in targets:
        if deadline and time.time() > deadline: print('check-host: deadline, submitted', len(ids)); break
        for attempt in range(3):
            try:
                ids[t] = get(f'https://check-host.net/check-tcp?host={urllib.parse.quote(t)}&{nodes}')['request_id']
                streak = 0; break
            except Exception as e:
                fails += 1; streak += 1; err = e
                time.sleep(5 * (attempt + 1))   # rate limited: back off
        if streak >= 12:
            print('check-host: stopping submissions after repeated errors:', err)
            if not ids: return None
            break
        time.sleep(1.0)
    print(f'check-host: submitted {len(ids)}/{len(targets)}  errors {fails}')
    if not ids: return None
    time.sleep(15)
    def result(item):
        t, rid = item
        ok, r = None, {}
        for _ in range(3):
            try:
                r = get(f'https://check-host.net/check-result/{rid}')
            except Exception:
                time.sleep(3); continue
            if any(v is None for v in r.values()):
                time.sleep(5); continue
            break
        if r:
            ok = sum(1 for v in r.values() if v and isinstance(v[0], dict) and 'time' in v[0])
        return t, ok or 0
    with concurrent.futures.ThreadPoolExecutor(4) as ex:
        return dict(ex.map(result, ids.items()))

def tag_uri(uri, tag):
    proto = uri.split('://')[0]
    if proto == 'vmess':
        try:
            jj = json.loads(b64d(uri[8:].split('#')[0])); jj['ps'] = tag
            return 'vmess://' + base64.b64encode(json.dumps(jj, ensure_ascii=False).encode()).decode()
        except Exception:
            return uri
    return uri.split('#')[0] + '#' + urllib.parse.quote(tag)

def main():
    out = sys.argv[sys.argv.index('--out') + 1] if '--out' in sys.argv else os.path.join(HERE, 'out')
    srcf = sys.argv[sys.argv.index('--sources') + 1] if '--sources' in sys.argv else os.path.join(HERE, 'sources.txt')
    os.makedirs(out, exist_ok=True)
    T0 = time.time()
    raw = []
    urls = [l.split('#')[0].strip() for l in open(srcf) if l.strip() and not l.startswith('#')]
    def fetch(url):
        try:
            return url, extract(urllib.request.urlopen(url, timeout=60).read().decode('utf-8', 'ignore')), None
        except Exception as e:
            return url, [], e
    with concurrent.futures.ThreadPoolExecutor(8) as ex:
        for url, u, e in ex.map(fetch, urls):
            raw += u
            print(f'{len(u):6d}  {url}' if e is None else f'FAIL {url} {e}')
    seen, uniq, unsupported = {}, [], 0
    for uri in raw:
        r = parse(uri)
        if not r: continue
        key, ob, name = r
        if key in seen: continue
        seen[key] = 1
        if ob is None: unsupported += 1; continue
        uniq.append((uri, ob))
    print(f'total {len(raw)}  unique {len(seen)}  testable {len(uniq)}  unsupported {unsupported}')
    # time budget: the workflow has a hard timeout, so every stage gets a deadline
    BUDGET = float(os.environ.get('TIME_BUDGET_MIN', 32)) * 60
    def at(frac): return T0 + BUDGET * frac
    # test order: one encrypted (Iran-usable) config per server first (sources.txt order, validated
    # lists first), then other configs on the same servers, then unencrypted ones. A deadline
    # therefore only cuts the least useful part.
    first_srv, rank = set(), []
    for k, (u_, ob_) in enumerate(uniq):
        if resilience(ob_) is None: rank.append(2); continue
        sv = f'{server_of(ob_)}:{port_of(ob_)}'
        rank.append(1 if sv in first_srv else 0); first_srv.add(sv)
    order = sorted(range(len(uniq)), key=lambda k: rank[k])
    uniq = [uniq[k] for k in order]
    print(f'encrypted servers {len(first_srv)}')
    results = {}
    B = 300
    n_alive_tested = 0
    for i in range(0, len(uniq), B):
        if time.time() > at(0.5):
            print(f'alive test: deadline, stopped at {i}/{len(uniq)}'); break
        batch = [(j, uniq[j][1]) for j in range(i, min(i + B, len(uniq)))]
        results.update(test_batch(valid_only(batch), 20000))
        n_alive_tested += len(batch)
        print(f'tested {min(i+B, len(uniq))}/{len(uniq)}  working so far {len(results)}', flush=True)
    by_ping = sorted(results.items(), key=lambda x: x[1])
    # speed test: one config per server, encrypted only, quota per family, fastest ping first
    seen_srv, fam = set(), {'ss': [], 'reality': [], 'tls': []}
    for j, ms in by_ping:
        r = resilience(uniq[j][1])
        if r is None: continue
        srv = f'{server_of(uniq[j][1])}:{port_of(uniq[j][1])}'
        if srv in seen_srv: continue
        seen_srv.add(srv)
        fam['ss' if r == 3 else 'reality' if r == 0 else 'tls'].append((j, ms))
    alive = fam['ss'][:250] + fam['reality'][:250] + fam['tls'][:250]
    speeds = {}
    if alive:
        speeds = speed_batch([(j, uniq[j][1]) for j, _ in alive], 40000, deadline=at(0.66))
        print(f'speed-tested {len(alive)}  downloaded ok {len(speeds)}', flush=True)
    def spd_key(x):
        return (0, -speeds[x[0]]) if x[0] in speeds else (1, x[1])
    # sub.txt: everything alive, fastest download first
    good = sorted(by_ping, key=spd_key)
    SUB_MAX = int(os.environ.get('SUB_MAX', 2000))  # phones choke on subscriptions with thousands of entries
    lines = []
    for rank, (j, ms) in enumerate(good[:SUB_MAX], 1):
        uri = uniq[j][0]; proto = uri.split('://')[0]
        lines.append(tag_uri(uri, f'{rank:03d} {proto} ' + (f'{speeds[j]}Mbps ' if j in speeds else '') + f'{ms}ms'))
    # iran_candidates.txt: alive encrypted servers (downloaded ones first, then by ping) that
    # check-host.net nodes INSIDE Iran can TCP-connect to. This is only a pre-filter: the
    # Raspberry Pi in Iran does the real Xray download test and alone writes iran.txt / iran_plain.txt.
    pre = sorted(alive + [x for f in fam.values() for x in f[250:]], key=spd_key)
    CH_MAX = int(os.environ.get('CH_MAX', 500))
    cand_pool, tmap = [], {}
    for j, ms in pre:
        t = f'{server_of(uniq[j][1])}:{port_of(uniq[j][1])}'
        if t in tmap: continue
        tmap[t] = j; cand_pool.append(t)
        if len(cand_pool) >= CH_MAX: break
    reach = iran_reach(cand_pool, deadline=at(0.95)) if cand_pool else None
    n_cand = None
    if reach:
        ok = [(t, n) for t, n in reach.items() if n > 0]
        ok.sort(key=lambda tn: (-tn[1],) + spd_key((tmap[tn[0]], results[tmap[tn[0]]])))
        names = {0: 'reality', 1: 'cdn-tls', 2: 'tls', 3: 'ss'}
        cl = []
        for rank, (t, n) in enumerate(ok[:400], 1):
            j = tmap[t]; ob = uniq[j][1]
            cl.append(tag_uri(uniq[j][0], f'{rank:03d} {names[resilience(ob)]} IR{n}/8 ' + (f'{speeds[j]}Mbps ' if j in speeds else '') + f'{results[j]}ms'))
        print(f'check-host: checked {len(reach)}  reachable from Iran {len(ok)}')
        if cl:
            open(os.path.join(out, 'iran_candidates.txt'), 'w').write('\n'.join(cl) + '\n')
            n_cand = len(cl)
    else:
        print('check-host unavailable: keeping previous iran_candidates.txt')
    # iran.txt / iran_plain.txt are NOT written here: they are published by the Raspberry Pi
    # inside Iran (real Xray download test on an Iranian connection), see pi_stats.json.
    allp = '\n'.join(u for u, _ in uniq) + '\n'
    open(os.path.join(out, 'all.txt'), 'w').write(allp)
    open(os.path.join(out, 'all_base64.txt'), 'w').write(base64.b64encode(allp.encode()).decode())
    if len(lines) >= 5:  # keep the previous healthy list if the test itself broke
        body = '\n'.join(lines) + '\n'
        open(os.path.join(out, 'healthy.txt'), 'w').write(body)
        open(os.path.join(out, 'sub.txt'), 'w').write(base64.b64encode(body.encode()).decode())
    json.dump({'time_utc': time.strftime('%Y-%m-%d %H:%M', time.gmtime()), 'total': len(raw), 'unique': len(seen),
               'testable': len(uniq), 'alive_tested': n_alive_tested, 'working': len(results), 'in_sub': len(lines),
               'speed_tested': len(alive), 'speed_ok': len(speeds), 'iran_checked': len(reach or {}),
               'iran_api_ok': bool(reach), 'iran_candidates': n_cand, 'minutes': round((time.time() - T0) / 60, 1)},
              open(os.path.join(out, 'stats.json'), 'w'), indent=1)
    print(f'WORKING {len(results)}  SUB {len(lines)}  CANDIDATES {n_cand}  {round((time.time() - T0) / 60, 1)} min')

if __name__ == '__main__':
    main()
