"""Run with python bench/v2-tunnel/mux_open.py PATH_TO_SERVER [OTHER_SERVER ...]."""
import socket
import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "server/tests/proxy"))
from tunnel_test import RawWsClient, encode_mux, encode_open, mux_peer


def sample(endpoint, count):
    ws = RawWsClient(*endpoint, "/t/mux/mux", subprotocol="wormhole-tunnel-mux-v1")
    try:
        ws.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        ids = range(1, count + 1)
        start = time.perf_counter()
        for stream_id in ids:
            ws.send_binary(encode_open(stream_id, "fixture.local", 443))
        replies = {ws.recv_binary() for _ in ids}
        elapsed = (time.perf_counter() - start) * 1000
        if replies != {encode_mux(2, stream_id) for stream_id in ids}:
            raise RuntimeError(f"unexpected stream replies {replies!r}")
        return elapsed
    finally:
        ws.send_close()
        ws.close()


def main():
    if len(sys.argv) < 2:
        raise SystemExit(__doc__)
    for path in sys.argv[1:]:
        print(path, "with 80 ms per local CONNECT handshake")
        with mux_peer(str(Path(path).resolve()), lambda: time.sleep(0.080)) as endpoint:
            for count in (1, 16):
                samples = []
                for _ in range(6):
                    samples.append(round(sample(endpoint, count), 2))
                    time.sleep(0.1)  # Allow the previous session to release its slots.
                print(count, "streams, median ms after warmup", statistics.median(samples[1:]), samples[1:])


if __name__ == "__main__":
    main()
