"""
GIFGuard AI - starter dataset builder
Downloads GIFs listed in Google's Web Images dataset, creates harmless
synthetic suspicious variants, and extracts a CSV feature table.

IMPORTANT:
- Synthetic suspicious samples are NOT real malware.
- This project is a structural anomaly screening demo, not an antivirus.
- Respect each image's individual licence and attribution in images.csv.
"""
from pathlib import Path
import csv
import hashlib
import math
import re
import time
from collections import Counter
from urllib.parse import urlparse

import requests
from PIL import Image, ImageSequence, UnidentifiedImageError

ROOT = Path(__file__).resolve().parent
BENIGN_DIR = ROOT / "data" / "benign"
SUSPICIOUS_DIR = ROOT / "data" / "suspicious"
CSV_OUT = ROOT / "gif_dataset.csv"
SOURCE_CSV = "https://raw.githubusercontent.com/google-research-datasets/web-images/main/images.csv"

# Start small. Increase after confirming the pipeline works.
MAX_BENIGN = 100
REQUEST_TIMEOUT = 20
USER_AGENT = "GIFGuardAI-Educational-Research/1.0"

def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())

def get_gif_urls():
    print("Fetching Google Web Images metadata...")
    r = requests.get(SOURCE_CSV, timeout=REQUEST_TIMEOUT,
                     headers={"User-Agent": USER_AGENT})
    r.raise_for_status()
    lines = r.text.splitlines()
    reader = csv.DictReader(lines)
    selected = []
    for row in reader:
        fmt = (row.get("Format") or "").strip().lower()
        animated = (row.get("Animated") or "").strip().lower()
        direct = (row.get("Direct link or conversion command line") or "").strip()
        # Only download entries explicitly listed as GIF; prefer animated GIFs.
        if fmt == "gif":
            match = re.search(r"https?://[^\s\"'<>]+", direct)
            if match:
                url = match.group(0).rstrip("),;")
                selected.append((url, row))
    # Keep order and unique URLs
    seen = set()
    unique = []
    for item in selected:
        if item[0] not in seen:
            seen.add(item[0])
            unique.append(item)
    return unique

def download_gifs():
    BENIGN_DIR.mkdir(parents=True, exist_ok=True)
    existing = list(BENIGN_DIR.glob("*.gif"))
    if len(existing) >= MAX_BENIGN:
        print(f"Already have {len(existing)} benign GIFs; skipping download.")
        return existing[:MAX_BENIGN]

    candidates = get_gif_urls()
    print(f"Found {len(candidates)} GIF entries in metadata.")
    session = requests.Session()
    session.headers.update({"User-Agent": USER_AGENT})
    downloaded = []
    for idx, (url, metadata) in enumerate(candidates, start=1):
        if len(downloaded) >= MAX_BENIGN:
            break
        try:
            response = session.get(url, timeout=REQUEST_TIMEOUT)
            response.raise_for_status()
            content = response.content
            if not content.startswith((b"GIF87a", b"GIF89a")):
                continue
            # Pillow verification rejects many truncated/non-GIF files.
            from io import BytesIO
            with Image.open(BytesIO(content)) as im:
                if im.format != "GIF":
                    continue
                im.verify()
            name = f"benign_{len(downloaded)+1:04d}_{sha256(content)[:8]}.gif"
            path = BENIGN_DIR / name
            path.write_bytes(content)
            downloaded.append(path)
            print(f"Downloaded {len(downloaded)}/{MAX_BENIGN}: {name}")
            time.sleep(0.15)
        except Exception as exc:
            print(f"Skipped source {idx}: {type(exc).__name__}")
    if not downloaded:
        downloaded = list(BENIGN_DIR.glob("*.gif"))[:MAX_BENIGN]
    print(f"Benign GIFs available: {len(downloaded)}")
    return downloaded

def make_synthetic_suspicious(benign_files):
    SUSPICIOUS_DIR.mkdir(parents=True, exist_ok=True)
    created = []
    # Append a harmless, clearly-labelled marker after the GIF trailer.
    # This simulates trailing-data anomalies; it is not executable code.
    marker = b"\nGIFGUARD_EDUCATIONAL_TEST_MARKER\n"
    for src in benign_files:
        raw = src.read_bytes()
        if not raw.startswith((b"GIF87a", b"GIF89a")):
            continue
        out = SUSPICIOUS_DIR / (src.stem + "_synthetic_trailing_data.gif")
        out.write_bytes(raw + marker)
        created.append(out)
    print(f"Created {len(created)} synthetic suspicious variants.")
    return created

def extract_features(path: Path, label: int, source_group: str, sample_type: str):
    raw = path.read_bytes()
    header = raw[:6].decode("ascii", errors="replace")
    trailer_pos = raw.rfind(b";")  # heuristic: last GIF trailer byte
    trailing_bytes = len(raw) - trailer_pos - 1 if trailer_pos >= 0 else len(raw)
    has_mz = int(b"MZ" in raw)
    lower = raw.lower()
    has_script_string = int(
        b"<script" in lower or b"javascript:" in lower or b"<?php" in lower
    )

    width = height = frame_count = 0
    try:
        with Image.open(path) as im:
            width, height = im.size
            frame_count = getattr(im, "n_frames", 1)
    except (UnidentifiedImageError, OSError, ValueError):
        pass

    return {
        "file_name": path.name,
        "source_group": source_group,
        "sample_type": sample_type,
        "file_size": len(raw),
        "width": width,
        "height": height,
        "frame_count": frame_count,
        "header_version": header,
        "valid_gif_signature": int(raw.startswith((b"GIF87a", b"GIF89a"))),
        "trailer_found": int(trailer_pos >= 0),
        "trailing_data_bytes": max(0, trailing_bytes),
        "has_trailing_data": int(trailing_bytes > 0),
        "entropy": round(shannon_entropy(raw), 6),
        "trailing_entropy": round(shannon_entropy(raw[trailer_pos+1:]) if trailer_pos >= 0 else 0, 6),
        "has_mz_signature": has_mz,
        "has_script_like_string": has_script_string,
        "label": label,
    }

def build_csv(benign_files, suspicious_files):
    rows = []
    for p in benign_files:
        rows.append(extract_features(p, 0, p.stem, "original_benign"))
    # The source_group ties each modified file to its original.
    for p in suspicious_files:
        group = p.name.replace("_synthetic_trailing_data", "")
        rows.append(extract_features(p, 1, group, "synthetic_trailing_data"))
    if not rows:
        raise RuntimeError("No GIF files were available. Check internet access and dataset URLs.")
    fieldnames = list(rows[0].keys())
    with CSV_OUT.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)
    print(f"\nSaved {len(rows)} rows to: {CSV_OUT}")
    print("Label counts:", Counter(row["label"] for row in rows))

def main():
    benign = download_gifs()
    suspicious = make_synthetic_suspicious(benign)
    build_csv(benign, suspicious)
    print("\nDone. Open gif_dataset.csv in Excel or pandas.")

if __name__ == "__main__":
    main()
