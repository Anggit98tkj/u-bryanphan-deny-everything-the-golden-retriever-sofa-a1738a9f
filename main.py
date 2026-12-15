#!/usr/bin/env python3
"""Deny Everything: golden retriever sofa cushion cartoon.

Copies the bundled retriever.png artwork to the output location the
make.fun gate reads. The image is validated first (PNG signature,
1024x1024 dimensions, at most 1 MiB) so a corrupt asset fails loudly
instead of producing an invalid entry.
"""

import os
import shutil
import struct
import sys
from pathlib import Path

PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
MAX_BYTES = 1_048_576
EXPECTED_WIDTH = 1024
EXPECTED_HEIGHT = 1024


def validate_png(path: Path) -> None:
    data = path.read_bytes()
    if len(data) > MAX_BYTES:
        raise ValueError(f"{path.name} is {len(data)} bytes, over the 1 MiB gate")
    if not data.startswith(PNG_SIGNATURE):
        raise ValueError(f"{path.name} does not start with a PNG signature")
    # The IHDR chunk follows the signature: 4 byte length, 4 byte type,
    # then width and height as big endian uint32 values.
    if len(data) < 24 or data[12:16] != b"IHDR":
        raise ValueError(f"{path.name} has no IHDR chunk")
    width, height = struct.unpack(">II", data[16:24])
    if (width, height) != (EXPECTED_WIDTH, EXPECTED_HEIGHT):
        raise ValueError(
            f"{path.name} is {width}x{height}, expected "
            f"{EXPECTED_WIDTH}x{EXPECTED_HEIGHT}"
        )
    # A whole PNG ends with the empty IEND chunk; a truncated asset
    # would fail the gate, so refuse it here with a clear message.
    if not data.endswith(b"\x00\x00\x00\x00IEND\xaeB`\x82"):
        raise ValueError(f"{path.name} is truncated: no IEND chunk")


def main(argv: list[str]) -> int:
    source = Path(__file__).resolve().parent / "retriever.png"
    if argv:
        destination = Path(argv[0])
    else:
        output_dir = Path(os.environ.get("MAKEFUN_OUTPUT_DIR", "/output"))
        destination = output_dir / "entry.png"
    validate_png(source)
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, destination)
    print(f"wrote {destination} ({destination.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
