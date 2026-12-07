#!/usr/bin/env python3
"""Test-only bridge between the rootless-Podman network namespace and a host service.

One side accepts TCP inside the rootless network namespace and connects to a Unix
socket. The other accepts that Unix socket on the host and connects to the real
loopback service. Connections are paired one-for-one; no address or credential is
written here.
"""

import argparse
import os
import socket
import threading


def pump(source, sink):
    try:
        while True:
            data = source.recv(65536)
            if not data:
                break
            sink.sendall(data)
    except OSError:
        pass
    try:
        sink.shutdown(socket.SHUT_WR)
    except OSError:
        pass


def relay(left, right):
    thread = threading.Thread(target=pump, args=(left, right), daemon=True)
    thread.start()
    pump(right, left)
    thread.join(timeout=2)
    for sock in (left, right):
        try:
            sock.close()
        except OSError:
            pass


def serve(listener, connect, ready, pid_file):
    if pid_file:
        with open(pid_file, "w", encoding="ascii") as f:
            f.write(str(os.getpid()) + "\n")
    if ready:
        with open(ready, "w", encoding="ascii") as f:
            f.write("ready\n")
    while True:
        client, _ = listener.accept()
        try:
            upstream = connect()
        except OSError:
            client.close()
            continue
        threading.Thread(target=relay, args=(client, upstream), daemon=True).start()


def tcp_connect(host, port):
    def open_tcp():
        return socket.create_connection((host, port), timeout=5)

    return open_tcp


def unix_connect(path):
    def open_unix():
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.connect(path)
        return sock

    return open_unix


def main():
    parser = argparse.ArgumentParser()
    mode = parser.add_subparsers(dest="mode", required=True)
    inside = mode.add_parser("inside-netns")
    inside.add_argument("--listen-host", required=True)
    inside.add_argument("--listen-port", type=int, required=True)
    inside.add_argument("--unix", required=True)
    outside = mode.add_parser("host")
    outside.add_argument("--unix", required=True)
    outside.add_argument("--connect-host", required=True)
    outside.add_argument("--connect-port", type=int, required=True)
    for sub in (inside, outside):
        sub.add_argument("--ready")
        sub.add_argument("--pid-file")
    args = parser.parse_args()

    if args.mode == "inside-netns":
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((args.listen_host, args.listen_port))
        connect = unix_connect(args.unix)
    else:
        try:
            os.unlink(args.unix)
        except FileNotFoundError:
            pass
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listener.bind(args.unix)
        os.chmod(args.unix, 0o600)
        connect = tcp_connect(args.connect_host, args.connect_port)
    listener.listen(64)
    serve(listener, connect, args.ready, args.pid_file)


if __name__ == "__main__":
    main()
