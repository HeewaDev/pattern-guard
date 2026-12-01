#!/usr/bin/env python3
"""Benchmark upstream: answers 200 to every request (any method, any path, any size).

A raw asyncio HTTP/1.1 server, so there are no request-line or header limits of its own
(http.server answers 414 / 431 / 501 for some requests, which would look like a WAF).
Usage: upstream.py [port]   (listens on 127.0.0.1)
"""
import asyncio
import sys

MAX_HEAD = 16 * 1024 * 1024
BODY = b"<html><body>ok</body></html>\n"
COUNT = 0


async def read_chunked(reader):
    while True:
        line = await reader.readline()
        if not line:
            return
        size = int(line.split(b";", 1)[0].strip() or b"0", 16)
        if size == 0:
            # trailers until an empty line
            while True:
                t = await reader.readline()
                if t in (b"\r\n", b"\n", b""):
                    return
        await reader.readexactly(size)
        await reader.readline()


async def handle(reader, writer):
    global COUNT
    try:
        while True:
            try:
                head = await reader.readuntil(b"\r\n\r\n")
            except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, ConnectionError):
                break
            lines = head.split(b"\r\n")
            method = lines[0].split(b" ", 1)[0].upper()
            headers = {}
            for ln in lines[1:]:
                if b":" in ln:
                    k, v = ln.split(b":", 1)
                    headers[k.strip().lower()] = v.strip()
            if headers.get(b"expect", b"").lower() == b"100-continue":
                writer.write(b"HTTP/1.1 100 Continue\r\n\r\n")
            close = headers.get(b"connection", b"").lower() == b"close"
            if b"chunked" in headers.get(b"transfer-encoding", b"").lower():
                await read_chunked(reader)
            else:
                cl = headers.get(b"content-length", b"0") or b"0"
                if cl.isdigit():
                    n = int(cl)
                    if n:
                        await reader.readexactly(n)
                else:  # unreadable length (a test of the WAF's): answer, then close
                    close = True
            COUNT += 1
            resp = (
                b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
                + b"Content-Length: %d\r\n" % len(BODY)
                + (b"Connection: close\r\n" if close else b"")
                + b"\r\n"
            )
            writer.write(resp if method == b"HEAD" else resp + BODY)
            await writer.drain()
            if close:
                break
    except Exception as e:  # never answer anything but 200; just drop the connection
        print(f"upstream: {type(e).__name__}: {e}", file=sys.stderr, flush=True)
    finally:
        try:
            writer.close()
        except Exception:
            pass


async def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 18081
    server = await asyncio.start_server(handle, "127.0.0.1", port, limit=MAX_HEAD)
    print(f"upstream listening on 127.0.0.1:{port}", flush=True)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
