"""Child process that runs the QR decoder (see scamshield.qr._DecoderProcess).

Why a process: zxing-cpp is native code, and a running thread cannot be stopped. The QR
review found an image of tiled finder patterns (a 198 KB PNG) that kept the decoder busy
for 208 s, holding the single screenshot worker the whole time. A process can be killed.

Protocol (binary, over stdin/stdout, one request at a time):
  child  -> parent: a frame {"ready": true} once imports are done;
  parent -> child : 8 bytes (height, width as big-endian uint32) + height*width gray bytes;
  child  -> parent: a frame with a JSON list of {"valid", "text", "corners"}.
A frame is a 4-byte big-endian length followed by that many bytes of UTF-8 JSON.
EOF on stdin (the parent closed the pipe or died) ends the child.
"""

from __future__ import annotations

import json
import sys

MAX_PIXELS = 30_000_000  # the parent sends at most 25 MP (load_image_safely's cap)


def _send(out, obj) -> None:
    data = json.dumps(obj).encode("utf-8")
    out.write(len(data).to_bytes(4, "big") + data)
    out.flush()


def _read_exact(inp, n: int) -> bytes | None:
    data = inp.read(n)
    return data if data is not None and len(data) == n else None


def main() -> int:
    import numpy as np
    import zxingcpp

    inp, out = sys.stdin.buffer, sys.stdout.buffer
    _send(out, {"ready": True})
    while True:
        header = _read_exact(inp, 8)
        if header is None:
            return 0
        h, w = int.from_bytes(header[:4], "big"), int.from_bytes(header[4:], "big")
        if not (0 < h * w <= MAX_PIXELS):
            return 2  # protocol violation: stop rather than guess
        data = _read_exact(inp, h * w)
        if data is None:
            return 0
        gray = np.frombuffer(data, dtype=np.uint8).reshape(h, w)
        found = zxingcpp.read_barcodes(gray, formats=zxingcpp.BarcodeFormat.QRCode,
                                       return_errors=True)
        results = []
        for b in found:
            p = b.position
            corners = [[q.x, q.y] for q in (p.top_left, p.top_right, p.bottom_right,
                                            p.bottom_left)]
            results.append({"valid": bool(b.valid), "text": b.text if b.valid else "",
                            "corners": corners})
        _send(out, results)


if __name__ == "__main__":
    sys.exit(main())
