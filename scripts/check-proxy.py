#!/usr/bin/env python3
"""taka reaches the network through the proxy of the environment, and never round it.

usage: scripts/check-proxy.py <taka binary>        (it needs the network)"""
import os, select, socket, subprocess, sys, tempfile, threading

asked, refuse = [], False


def relay(client):
    head = b""
    while b"\r\n\r\n" not in head:
        head += client.recv(4096)
    lines = head.decode().split("\r\n")
    asked.append((lines[0].split()[1], "Proxy-Authorization: Basic dXNlcjpwQHNz" in lines))
    if refuse:
        client.sendall(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
        return client.close()
    host, port = lines[0].split()[1].rsplit(":", 1)
    try:
        server = socket.create_connection((host.strip("[]"), int(port)), 3)
    except OSError:
        return client.close()
    client.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
    while True:
        for side in select.select([client, server], [], [])[0]:
            data = side.recv(65536)
            if not data:
                client.close()
                return server.close()
            (server if side is client else client).sendall(data)


listener = socket.create_server(("127.0.0.1", 0))


def serve():
    while True:
        threading.Thread(target=relay, args=(listener.accept()[0],), daemon=True).start()


threading.Thread(target=serve, daemon=True).start()
proxy = f"http://user:p%40ss@127.0.0.1:{listener.getsockname()[1]}"


def check(*what, **env):
    asked.clear()
    with tempfile.TemporaryDirectory() as home:
        done = subprocess.run([sys.argv[1], "check", *(what or ("cargo", "serde@1.0.200"))], capture_output=True, text=True,
                              env={"HOME": home, "PATH": os.environ["PATH"], **env})
    assert "p%40ss" not in done.stdout + done.stderr and "p@ss" not in done.stdout + done.stderr, "the password is shown"
    return done.returncode, {host for host, _ in asked}, all(known for _, known in asked), done.stdout


code, hosts, known, _ = check(HTTPS_PROXY=proxy)
assert code == 0 and "index.crates.io:443" in hosts and "api.osv.dev:443" in hosts and known, (code, hosts, known)
code, hosts, _, _ = check(HTTPS_PROXY=proxy, NO_PROXY="*.crates.io")
assert code == 0 and "index.crates.io:443" not in hosts and "api.osv.dev:443" in hosts, (code, hosts)
code, _, _, said = check(ALL_PROXY="socks5://127.0.0.1:1")
assert code == 1 and "ALL_PROXY: expected http://host:port" in said, (code, said)
# A host that is an address, in any spelling, and one that only the proxy's machine has.
for image in ["1.1.1.1/a/b:1.0", "[2606:4700:4700:0:0:0:0:1111]/a/b:1.0", "[2606:4700:4700:0::1111]/a/b:1.0"]:
    _, hosts, _, _ = check("docker", image, HTTPS_PROXY=proxy)
    assert hosts & {"1.1.1.1:443", "[2606:4700:4700::1111]:443"}, (image, hosts)
for image in ["localhost:8443/a/b:1.0", "10.0.0.1/a/b:1.0", "[::1]/a/b:1.0", "[::ffff:10.0.0.1]/a/b:1.0"]:
    code, hosts, _, said = check("docker", image, HTTPS_PROXY=proxy)
    assert code == 1 and not hosts and "private address" in said, (image, hosts, said)
# The first address of `localhost` may be ::1, where nothing listens.
code, hosts, _, said = check(HTTPS_PROXY=proxy.replace("127.0.0.1", "localhost"))
assert code == 0 and hosts, (code, said)
refuse = True
code, _, _, said = check(HTTPS_PROXY=proxy)
assert code == 1 and "the proxy answered 407" in said, (code, said)
print("ok")
