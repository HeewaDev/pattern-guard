#!/usr/bin/env python3
"""Upstream for the slow-connection runs (tools/eval/slowhttp/run.sh). Raw asyncio HTTP/1.1.

    GET /            a small HTML page (200)
    GET /big         BIG_BYTES of text/plain, written 16 KiB at a time as the gateway
                     takes it (so a slow reader holds the gateway, not this script's memory)
    GET /stall       text/plain, chunked: STALL_BYTES at once, then nothing, never
                     ending (an answer that stops half way; run.sh mode S, not a
                     slowhttptest mode: tested by us only)

Any other path answers like /. Request bodies are read and dropped.
Usage: upstream.py [port [address]]   (default 38090 on 127.0.0.1)
"""
import asyncio
import os
import sys

MAX_HEAD = 1024 * 1024
PAGE = b"<html><body>ok</body></html>\n"
BIG_BYTES = int(os.environ.get("BIG_BYTES", str(4 * 1024 * 1024)))
STALL_BYTES = int(os.environ.get("STALL_BYTES", str(240 * 1024)))
CHUNK = b"x" * 16384


async def read_chunked(reader):
    while True:
        line = await reader.readline()
        if not line:
            return
        size = int(line.split(b";", 1)[0].strip() or b"0", 16)
        if size == 0:
            while True:
                t = await reader.readline()
                if t in (b"\r\n", b"\n", b""):
                    return
        await reader.readexactly(size)
        await reader.readline()


async def big(writer, head_only):
    writer.write(
        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
        + b"Content-Length: %d\r\n\r\n" % BIG_BYTES
    )
    if head_only:
        return
    left = BIG_BYTES
    while left > 0:
        n = min(left, len(CHUNK))
        writer.write(CHUNK[:n])
        left -= n
        await writer.drain()


async def stall(writer):
    writer.write(
        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n"
        + b"%x\r\n" % STALL_BYTES
        + b"y" * STALL_BYTES
        + b"\r\n"
    )
    await writer.drain()
    await asyncio.Event().wait()  # until the gateway closes the connection


async def handle(reader, writer):
    try:
        while True:
            try:
                head = await reader.readuntil(b"\r\n\r\n")
            except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, ConnectionError):
                break
            lines = head.split(b"\r\n")
            first = lines[0].split(b" ")
            method = first[0].upper()
            path = first[1] if len(first) > 1 else b"/"
            headers = {}
            for ln in lines[1:]:
                if b":" in ln:
                    k, v = ln.split(b":", 1)
                    headers[k.strip().lower()] = v.strip()
            if b"chunked" in headers.get(b"transfer-encoding", b"").lower():
                await read_chunked(reader)
            else:
                n = int(headers.get(b"content-length", b"0") or b"0")
                if n:
                    await reader.readexactly(n)
            if path.startswith(b"/big"):
                await big(writer, method == b"HEAD")
            elif path.startswith(b"/stall"):
                await stall(writer)
                break
            else:
                resp = (
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
                    + b"Content-Length: %d\r\n\r\n" % len(PAGE)
                )
                writer.write(resp if method == b"HEAD" else resp + PAGE)
            await writer.drain()
    except Exception:  # a client gone mid-answer: just drop the connection
        pass
    finally:
        try:
            writer.close()
        except Exception:
            pass


async def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 38090
    host = sys.argv[2] if len(sys.argv) > 2 else "127.0.0.1"
    server = await asyncio.start_server(handle, host, port, limit=MAX_HEAD, backlog=4096)
    print(f"upstream listening on {host}:{port}", flush=True)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
