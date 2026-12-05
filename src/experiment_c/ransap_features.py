import csv
import io
import math
import zipfile
from pathlib import Path
from collections import defaultdict

ROOT = Path("datasets/raw/ransap")
OUT = Path("results/experiment_c/ransap")

EXECUTIONS = [
    {
        "run": "Sodinokibi-w10dirs-01",
        "execution": "Sodinokibi-20210209_20-18-32",
        "read": ROOT / "Sodinokibi-w10dirs-01/Sodinokibi-20210209_20-18-32/ata_read.csv",
        "write": ROOT / "Sodinokibi-w10dirs-01/Sodinokibi-20210209_20-18-32/ata_write.csv",
        "zip": False,
    },
    {
        "run": "Sodinokibi-w10dirs-17",
        "execution": "Sodinokibi-20211006_17-40-55",
        "read": ROOT / "Sodinokibi-w10dirs-17/Sodinokibi-20211006_17-40-55/ata_read.csv",
        "write": ROOT / "Sodinokibi-w10dirs-17/Sodinokibi-20211006_17-40-55/ata_write.zip",
        "zip": True,
    },
]


def open_trace(path, compressed=False):
    if compressed:
        archive = zipfile.ZipFile(path)
        member = next(
            name for name in archive.namelist()
            if name.endswith("/ata_write.csv")
        )
        return archive, archive.open(member)

    return None, path.open("rb")


def rows_from(stream):
    text = io.TextIOWrapper(stream, encoding="utf-8", newline="")
    return csv.reader(text)


def timestamp(row):
    return int(row[0]) + int(row[1]) / 1_000_000_000


def inspect_execution(item):
    # Pass 1: find the common execution time range.
    first_ts = None
    last_ts = None
    row_counts = {"read": 0, "write": 0}

    for kind in ("read", "write"):
        archive, stream = open_trace(
            item[kind], compressed=(kind == "write" and item["zip"])
        )
        try:
            for row in rows_from(stream):
                if not row:
                    continue
                ts = timestamp(row)
                first_ts = ts if first_ts is None else min(first_ts, ts)
                last_ts = ts if last_ts is None else max(last_ts, ts)
                row_counts[kind] += 1
        finally:
            stream.close()
            if archive:
                archive.close()

    # Pass 2: aggregate activity into one-second windows.
    windows = defaultdict(lambda: {
        "read_ops": 0, "read_bytes": 0,
        "write_ops": 0, "write_bytes": 0,
        "entropy1_sum": 0.0, "entropy2_sum": 0.0,
        "entropy_count": 0,
    })

    stats = {
        "read": {"size_sum": 0, "size_sq_sum": 0, "min_size": None, "max_size": None},
        "write": {"size_sum": 0, "size_sq_sum": 0, "min_size": None, "max_size": None},
    }
    entropy = {
        "entropy1_sum": 0.0, "entropy2_sum": 0.0,
        "entropy1_min": float("inf"), "entropy1_max": float("-inf"),
        "entropy2_min": float("inf"), "entropy2_max": float("-inf"),
        "count": 0,
    }

    for kind in ("read", "write"):
        archive, stream = open_trace(
            item[kind], compressed=(kind == "write" and item["zip"])
        )
        try:
            for row in rows_from(stream):
                if not row:
                    continue

                ts = timestamp(row)
                size = int(row[3])
                second = int(ts - first_ts)
                bucket = windows[second]

                bucket[f"{kind}_ops"] += 1
                bucket[f"{kind}_bytes"] += size

                current = stats[kind]
                current["size_sum"] += size
                current["size_sq_sum"] += size * size
                current["min_size"] = size if current["min_size"] is None else min(current["min_size"], size)
                current["max_size"] = size if current["max_size"] is None else max(current["max_size"], size)

                if kind == "write":
                    e1, e2 = float(row[4]), float(row[5])
                    entropy["entropy1_sum"] += e1
                    entropy["entropy2_sum"] += e2
                    entropy["entropy1_min"] = min(entropy["entropy1_min"], e1)
                    entropy["entropy1_max"] = max(entropy["entropy1_max"], e1)
                    entropy["entropy2_min"] = min(entropy["entropy2_min"], e2)
                    entropy["entropy2_max"] = max(entropy["entropy2_max"], e2)
                    entropy["count"] += 1

                    bucket["entropy1_sum"] += e1
                    bucket["entropy2_sum"] += e2
                    bucket["entropy_count"] += 1
        finally:
            stream.close()
            if archive:
                archive.close()

    duration = last_ts - first_ts
    total_read = sum(v["read_bytes"] for v in windows.values())
    total_write = sum(v["write_bytes"] for v in windows.values())
    total_ops = row_counts["read"] + row_counts["write"]

    summary = {
        "run": item["run"],
        "execution": item["execution"],
        "duration_seconds": round(duration, 6),
        "read_operations": row_counts["read"],
        "write_operations": row_counts["write"],
        "total_operations": total_ops,
        "read_bytes": total_read,
        "write_bytes": total_write,
        "total_bytes": total_read + total_write,
        "read_iops": round(row_counts["read"] / duration, 4),
        "write_iops": round(row_counts["write"] / duration, 4),
        "total_iops": round(total_ops / duration, 4),
        "read_bytes_per_second": round(total_read / duration, 4),
        "write_bytes_per_second": round(total_write / duration, 4),
        "write_read_operation_ratio": round(
            row_counts["write"] / row_counts["read"], 6
        ),
    }

    for kind in ("read", "write"):
        count = row_counts[kind]
        current = stats[kind]
        mean = current["size_sum"] / count
        variance = max(
            0.0, current["size_sq_sum"] / count - mean * mean
        )
        summary[f"{kind}_mean_transfer_bytes"] = round(mean, 4)
        summary[f"{kind}_std_transfer_bytes"] = round(math.sqrt(variance), 4)
        summary[f"{kind}_min_transfer_bytes"] = current["min_size"]
        summary[f"{kind}_max_transfer_bytes"] = current["max_size"]

    n = entropy["count"]
    summary["write_entropy1_mean"] = round(entropy["entropy1_sum"] / n, 6)
    summary["write_entropy1_min"] = round(entropy["entropy1_min"], 6)
    summary["write_entropy1_max"] = round(entropy["entropy1_max"], 6)
    summary["write_entropy2_mean"] = round(entropy["entropy2_sum"] / n, 6)
    summary["write_entropy2_min"] = round(entropy["entropy2_min"], 6)
    summary["write_entropy2_max"] = round(entropy["entropy2_max"], 6)

    window_path = OUT / f"{item['execution']}_1s_windows.csv"
    with window_path.open("w", newline="") as f:
        fields = [
            "second", "read_ops", "read_bytes", "write_ops", "write_bytes",
            "entropy1_mean", "entropy2_mean",
        ]
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()

        for second in sorted(windows):
            v = windows[second]
            n_entropy = v["entropy_count"]
            writer.writerow({
                "second": second,
                "read_ops": v["read_ops"],
                "read_bytes": v["read_bytes"],
                "write_ops": v["write_ops"],
                "write_bytes": v["write_bytes"],
                "entropy1_mean": round(v["entropy1_sum"] / n_entropy, 6) if n_entropy else "",
                "entropy2_mean": round(v["entropy2_sum"] / n_entropy, 6) if n_entropy else "",
            })

    print(f"\nProcessed: {item['execution']}")
    print(f"Duration: {duration:.2f} seconds")
    print(f"Read operations: {row_counts['read']:,}")
    print(f"Write operations: {row_counts['write']:,}")
    print(f"Total IOPS: {summary['total_iops']:.2f}")
    print(f"Read MB/s: {summary['read_bytes_per_second'] / 1_000_000:.3f}")
    print(f"Write MB/s: {summary['write_bytes_per_second'] / 1_000_000:.3f}")
    print(f"Mean write entropy #1: {summary['write_entropy1_mean']}")
    print(f"Window output: {window_path}")

    return summary


OUT.mkdir(parents=True, exist_ok=True)
summaries = [inspect_execution(item) for item in EXECUTIONS]

summary_path = OUT / "execution_features.csv"
with summary_path.open("w", newline="") as f:
    writer = csv.DictWriter(f, fieldnames=list(summaries[0].keys()))
    writer.writeheader()
    writer.writerows(summaries)

print("\nSummary written:", summary_path)
