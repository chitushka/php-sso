import json
import sys
import tarfile
from pathlib import Path

marker = Path(sys.argv[2]).read_bytes().strip()
if len(marker) < 32:
    raise SystemExit("Missing canary")


def scan(stream):
    tail = b""
    while chunk := stream.read(1024 * 1024):
        data = tail + chunk
        if marker in data:
            raise SystemExit("Canary detected in image")
        tail = data[-len(marker):]


with tarfile.open(sys.argv[1]) as archive:
    manifest = json.load(archive.extractfile("manifest.json"))
    if not manifest or not all(item["Layers"] for item in manifest):
        raise SystemExit("Missing image layers")
    for item in manifest:
        scan(archive.extractfile(item["Config"]))
        for name in item["Layers"]:
            with tarfile.open(fileobj=archive.extractfile(name), mode="r|*") as layer:
                for entry in layer:
                    if entry.isfile():
                        scan(layer.extractfile(entry))
print("All image layers passed the canary check")
