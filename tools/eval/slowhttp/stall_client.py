#!/usr/bin/env python3
"""Clients of an answer the upstream stalls in (run.sh mode S; tested by us only, this is
not slowhttptest). Opens CONNS connections, spread over ADDRS source addresses
(127.1.0.1, 127.1.0.2, ...), sends `GET PATH` on each and keeps it open for DURATION
seconds, reading whatever comes. Prints, once a second and at the end, how many
connections are open and how many have received any byte of an answer.

Usage: stall_client.py HOST PORT PATH CONNS ADDRS DURATION
"""
import asyncio
import ipaddress
import sys
import time

HOST, PORT, PATH = sys.argv[1], int(sys.argv[2]), sys.argv[3]
CONNS, ADDRS, DURATION = int(sys.argv[4]), int(sys.argv[5]), float(sys.argv[6])
BASE = ipaddress.IPv4Address("127.1.0.1")

opened = answered = closed = failed = 0


async def one(i, deadline):
    global opened, answered, closed, failed
    src = str(BASE + (i % ADDRS))
    try:
        reader, writer = await asyncio.open_connection(HOST, PORT, local_addr=(src, 0))
    except OSError:
        failed += 1
        return
    opened += 1
    writer.write(f"GET {PATH} HTTP/1.1\r\nHost: shop.example\r\n\r\n".encode())
    got = False
    try:
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                break
            data = await asyncio.wait_for(reader.read(65536), left)
            if not data:
                closed += 1
                break
            if not got:
                got = True
                answered += 1
    except (asyncio.TimeoutError, OSError):
        pass
    finally:
        writer.close()


async def report(start, deadline):
    while time.monotonic() < deadline:
        await asyncio.sleep(1)
        t = int(time.monotonic() - start)
        print(f"{t}s: open {opened - closed}, answered {answered}, closed {closed}, failed {failed}", flush=True)


async def main():
    start = time.monotonic()
    deadline = start + DURATION
    tasks = []
    for i in range(CONNS):
        tasks.append(asyncio.create_task(one(i, deadline)))
        if i % 200 == 199:
            await asyncio.sleep(1)  # 200 connections a second, as slowhttptest -r 200
    await asyncio.gather(report(start, deadline), *tasks)
    print(f"end: connections {opened}, answered {answered}, closed by the gateway {closed}, failed {failed}")


asyncio.run(main())
