"""Summarize the Fluentd file buffer without querying the collector over HTTP."""
from pathlib import Path
from time import time


def queue_metrics(path):
    if not path:
        return None
    queued, staged, total, oldest = 0, 0, 0, None
    directory = Path(path)
    if not directory.is_dir():
        return None
    # Fluentd changes the chunk name when it moves from staged (b) to queued (q).
    for file in (directory / "events").glob("buffer.*.log"):
        try:
            stat = file.stat()
        except FileNotFoundError:
            continue
        name = file.name.split(".")[1]
        if name.startswith("q"):
            queued += 1
        elif name.startswith("b"):
            staged += 1
        else:
            continue
        total += stat.st_size
        oldest = stat.st_mtime if oldest is None else min(oldest, stat.st_mtime)
    return {"queued_chunks": queued, "staged_chunks": staged, "bytes": total,
            "oldest_chunk_idle_seconds": max(0, time() - oldest) if oldest is not None else None}
