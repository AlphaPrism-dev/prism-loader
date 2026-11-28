"""Select the released DSC-RX100M7 Phase B menu core for the offline MLV2 build."""
import argparse
import hashlib
import io
import os
from pathlib import Path
import stat
import tarfile


TARGET = "DSC-RX100M7 1.00 (29110_03.2021050601)"
# YoungTeurus/sony-rx100-mods@77880bfe1d92b3c4a32e33ba3a474f324503b423
ARCHIVE_SIZE = 204800
ARCHIVE_SHA256 = "ccd01c1f175351fc8e85bef3fea536917d48e8e969395df97db0874522ac1697"
CORE_SHA256 = "4cd97a78720c356cfeaf0051d4e906c2f52384e147b0ea254b5735aed3db8ef3"


def select_core(archive: Path, output: Path) -> None:
    with open(archive, "rb", opener=_open_input) as source:
        if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
            raise ValueError("Phase B archive must be a regular file")
        data = source.read(ARCHIVE_SIZE + 1)
    if len(data) != ARCHIVE_SIZE or hashlib.sha256(data).hexdigest() != ARCHIVE_SHA256:
        raise ValueError(f"Phase B archive does not match {TARGET}")
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as release:
        core = release.extractfile("core.bin").read()
    if hashlib.sha256(core).hexdigest() != CORE_SHA256:
        raise ValueError(f"Unexpected core.bin digest for {TARGET}")

    output.mkdir()
    core_file = output / "core.bin"
    target = None
    try:
        with core_file.open("xb") as target:
            target.write(core)
    except OSError:
        if target is not None:
            core_file.unlink(missing_ok=True)
        output.rmdir()
        raise


def _open_input(path, flags):
    return os.open(path, flags | getattr(os, "O_NONBLOCK", 0))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    try:
        select_core(args.archive, args.output)
    except (OSError, ValueError) as error:
        parser.exit(2, f"{error}\n")
    print(f"{TARGET}: {args.output / 'core.bin'} (SHA-256 {CORE_SHA256})")


if __name__ == "__main__":
    main()
