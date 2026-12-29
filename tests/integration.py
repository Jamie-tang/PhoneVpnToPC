"""Local-only integration: no TUN, no route changes, no real credentials."""
import json, pathlib, socket, socketserver, struct, subprocess, threading, time

ROOT = pathlib.Path(__file__).resolve().parents[1]
WORK = ROOT / 'tests' / 'work'
CORE = ROOT / 'release' / 'NetLink-v2.0.0' / 'core' / 'xray.exe'
if not CORE.exists():
    CORE = ROOT / 'release' / 'PhoneVpn-v1.0.3' / 'core' / 'xray.exe'


class LocalTcp(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            while data := self.request.recv(4096):
                self.request.sendall(data)
        except ConnectionResetError:
            pass


class UdpEcho(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        sock.sendto(data, self.client_address)


def free_port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def recv_exact(sock, count):
    result = b''
    while len(result) < count:
        data = sock.recv(count - len(result))
        if not data:
            raise RuntimeError('unexpected EOF')
        result += data
    return result


def socks(port, command, destination=('0.0.0.0', 0)):
    sock = socket.create_connection(('127.0.0.1', port), timeout=8)
    sock.sendall(b'\x05\x01\x00')
    assert recv_exact(sock, 2) == b'\x05\x00'
    sock.sendall(bytes([5, command, 0, 1]) + socket.inet_aton(destination[0]) + struct.pack('!H', destination[1]))
    header = recv_exact(sock, 4)
    assert header[:2] == b'\x05\x00', header
    assert header[3] == 1, header
    addr = socket.inet_ntoa(recv_exact(sock, 4))
    relay_port = struct.unpack('!H', recv_exact(sock, 2))[0]
    return sock, ('127.0.0.1' if addr == '0.0.0.0' else addr, relay_port)


def http_connect(port, destination):
    sock = socket.create_connection(('127.0.0.1', port), timeout=8)
    req = f'CONNECT {destination[0]}:{destination[1]} HTTP/1.1\r\nHost: {destination[0]}:{destination[1]}\r\n\r\n'.encode()
    sock.sendall(req)
    resp = b''
    while b'\r\n\r\n' not in resp:
        chunk = sock.recv(1024)
        if not chunk:
            raise RuntimeError('unexpected EOF during HTTP CONNECT')
        resp += chunk
    assert resp.startswith(b'HTTP/1.1 200'), resp
    return sock


def launch(path, log_name):
    log = open(WORK / log_name, 'w', encoding='utf-8')
    p = subprocess.Popen([str(CORE), 'run', '-c', str(path)], cwd=CORE.parent, stdout=log, stderr=log)
    return p, log


servers, processes = [], []
try:
    for server in [LocalTcp(('127.0.0.1', 0), Echo), socketserver.ThreadingUDPServer(('127.0.0.1', 0), UdpEcho)]:
        servers.append(server)
        threading.Thread(target=server.serve_forever, daemon=True).start()
    tcp, udp = servers
    tls_port, socks_port, http_port = free_port(), free_port(), free_port()
    client = json.loads((WORK / 'client.json').read_text(encoding='utf-8-sig'))
    client['outbounds'][0]['settings']['vnext'][0]['port'] = tls_port
    client['inbounds'][0]['port'] = socks_port
    client['inbounds'][1]['port'] = http_port
    server = {
        'log': {'loglevel': 'warning'},
        'inbounds': [{
            'listen': '127.0.0.1', 'port': tls_port, 'protocol': 'vless',
            'settings': {'clients': [{'id': '11111111-1111-4111-8111-111111111111'}], 'decryption': 'none'},
            'streamSettings': {
                'network': 'xhttp', 'security': 'tls',
                'xhttpSettings': {'path': '/fixture'},
                'tlsSettings': {'alpn': ['h2', 'http/1.1'], 'certificates': [{'certificateFile': str(WORK / 'cert.pem'), 'keyFile': str(WORK / 'key.pem')}]}
            }
        }],
        'outbounds': [{'protocol': 'freedom', 'settings': {'finalRules': [{'action': 'allow', 'ip': ['127.0.0.1/32']}]}}]
    }

    for name, config in [('server.json', server), ('client.json', client)]:
        path = WORK / name
        path.write_text(json.dumps(config), encoding='utf-8')
        result = subprocess.run([str(CORE), 'run', '-test', '-c', str(path)], capture_output=True, text=True)
        assert result.returncode == 0, result.stdout + result.stderr
        processes.append(launch(path, name + '.log'))

    for cfg_name in ['tun-config.json', 'tun-strict-config.json', 'batch-probe-config.json']:
        r = subprocess.run([str(CORE), 'run', '-test', '-c', str(WORK / cfg_name)], capture_output=True, text=True)
        assert r.returncode == 0, f'{cfg_name}: {r.stdout}{r.stderr}'

    time.sleep(1)
    assert all(p.poll() is None for p, _ in processes), 'core exited'

    with socks(socks_port, 1, tcp.server_address)[0] as s:
        payload = b'netlink-tcp-socks5-fixture'
        s.sendall(payload)
        assert recv_exact(s, len(payload)) == payload
    print('PASS TCP via SOCKS5 -> VLESS + xHTTP + verified TLS')

    with http_connect(http_port, tcp.server_address) as s:
        payload = b'netlink-tcp-http-connect-fixture'
        s.sendall(payload)
        assert recv_exact(s, len(payload)) == payload
    print('PASS TCP via HTTP CONNECT -> VLESS + xHTTP + verified TLS')

    control, relay = socks(socks_port, 3)
    with control, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(12)
        payload = b'netlink-udp-fixture'
        packet = b'\x00\x00\x00\x01' + socket.inet_aton(udp.server_address[0]) + struct.pack('!H', udp.server_address[1]) + payload
        s.sendto(packet, relay)
        answer, _ = s.recvfrom(8192)
        assert answer[:4] == b'\x00\x00\x00\x01', answer
        assert answer[10:] == payload, answer
    print('PASS UDP via SOCKS5 -> VLESS + xHTTP + verified TLS')

    processes[0][0].terminate()
    processes[0][0].wait(timeout=10)

    failed = False
    try:
        with socks(socks_port, 1, tcp.server_address)[0] as s:
            s.sendall(b'no-fallback')
            failed = s.recv(100) == b''
    except (OSError, RuntimeError, AssertionError):
        failed = True
    assert failed, 'Unexpected direct fallback with remote server stopped'
    print('PASS remote server unavailable => no direct TCP fallback')
    print('PASS production TUN (LAN-bypass + strict) and batch-probe configs accepted by core')
finally:
    for p, log in processes:
        if p.poll() is None:
            p.terminate()
        p.wait(timeout=10)
        log.close()
    for server in servers:
        server.shutdown()
        server.server_close()
