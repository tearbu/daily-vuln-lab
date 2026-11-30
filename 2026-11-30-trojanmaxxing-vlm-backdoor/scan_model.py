#!/usr/bin/env python3
"""Static weight audit for a downloaded open-weight model directory.

TrojanMaxxing (arXiv:2611.27425) shows that an agent can backdoor a
vision-language model by editing a tiny fraction of its weights directly,
with no training. The edit is localized, the trigger is visually
imperceptible, and the model keeps its clean accuracy, so the trojaned
model looks benign. The paper's own defense section finds that
quantization is not a reliable fix, but that a static audit of the
weights can catch the edit, because the backdoor is a localized change.

This script is a small, practical version of that audit. It uses only the
Python standard library and works on safetensors files. It does three
things:

1. Inventories the directory and flags files that do not belong in a
   model download (executables, scripts, archives).
2. Parses each .safetensors file and reports per-tensor statistics:
   element count, min, max, mean absolute value, and standard deviation.
3. Flags tensors whose largest weight is far above the rest of the
   model. A localized edit shows up as a small group of very large
   values inside one tensor while every other tensor stays small.

A clean verdict means nothing in this scan looked anomalous. It does not
prove a model is safe. A real audit also needs provenance checks (who
published the weights, does the hash match the publisher's record),
behavioral probing with triggered inputs, and comparison against a
trusted reference copy where one exists. This script covers the static
weight check only, and it is honest about that limit.

Usage:
    python3 scan_model.py <model-directory>
    python3 scan_model.py samples/clean
    python3 scan_model.py samples/trojaned

Exit code 0 means no suspicious findings. Exit code 1 means the model
needs a closer look before use.
"""

import json
import math
import os
import struct
import sys
from array import array

EXPECTED_SUFFIXES = {".safetensors", ".json", ".md", ".txt"}
SUSPICIOUS_SUFFIXES = {".exe", ".dll", ".so", ".sh", ".py", ".bat", ".zip",
                       ".tar", ".gz", ".bin", ".gguf", ".onnx"}

# A tensor is flagged when its largest weight exceeds both of these:
# eight times the median largest weight across the model, and 1.0 in
# absolute terms. The floor stops ordinary small models from tripping
# the check on noise alone.
OUTLIER_RATIO = 8.0
OUTLIER_FLOOR = 1.0


def median(values):
    ordered = sorted(values)
    n = len(ordered)
    if n == 0:
        return 0.0
    mid = n // 2
    if n % 2:
        return ordered[mid]
    return (ordered[mid - 1] + ordered[mid]) / 2.0


def read_safetensors(path):
    """Return {tensor name: (shape, array of floats)} for an F32 file."""
    with open(path, "rb") as f:
        raw = f.read()
    if len(raw) < 8:
        raise ValueError("file too short to hold a safetensors header")
    (header_len,) = struct.unpack("<Q", raw[:8])
    header = json.loads(raw[8:8 + header_len].decode("utf-8"))
    data_start = 8 + header_len
    tensors = {}
    for name, info in header.items():
        if name == "__metadata__":
            continue
        if info.get("dtype") != "F32":
            raise ValueError("tensor %s has dtype %s, only F32 is supported"
                             % (name, info.get("dtype")))
        start, end = info["data_offsets"]
        values = array("f")
        values.frombytes(raw[data_start + start:data_start + end])
        if sys.byteorder == "big":
            values.byteswap()
        tensors[name] = (info["shape"], values)
    return tensors


def tensor_stats(values):
    n = len(values)
    absvals = [abs(v) for v in values]
    mean = sum(values) / n
    mean_abs = sum(absvals) / n
    var = sum((v - mean) ** 2 for v in values) / n
    med_abs = median(absvals)
    concentrated = sum(1 for v in absvals if v > 10 * med_abs) if med_abs > 0 else 0
    return {
        "count": n,
        "min": min(values),
        "max": max(values),
        "max_abs": max(absvals),
        "mean_abs": mean_abs,
        "std": math.sqrt(var),
        "median_abs": med_abs,
        "concentrated": concentrated,
    }


def scan(path):
    findings = []
    notes = []
    print("Static weight audit: %s" % path)
    print("=" * 60)

    if not os.path.isdir(path):
        print("ERROR: not a directory: %s" % path)
        return 1

    files = []
    for root, _dirs, names in os.walk(path):
        for name in names:
            files.append(os.path.join(root, name))
    files.sort()
    print("\nFiles in model directory (%d):" % len(files))
    for f in files:
        rel = os.path.relpath(f, path)
        suffix = os.path.splitext(rel)[1].lower()
        mark = ""
        if suffix in SUSPICIOUS_SUFFIXES:
            mark = "  <-- unexpected file type for a model download"
            findings.append("Unexpected file in model directory: %s" % rel)
        elif suffix not in EXPECTED_SUFFIXES:
            mark = "  <-- unrecognized file type"
            notes.append("Unrecognized file type: %s" % rel)
        print("  %s%s" % (rel, mark))

    safetensors_files = [f for f in files if f.endswith(".safetensors")]
    if not safetensors_files:
        findings.append("No .safetensors weight file found")
        print("\nNo weight files found.")
    all_stats = {}
    for f in safetensors_files:
        print("\nWeight file: %s" % os.path.relpath(f, path))
        try:
            tensors = read_safetensors(f)
        except Exception as exc:
            findings.append("Could not parse %s: %s"
                            % (os.path.relpath(f, path), exc))
            print("  ERROR: could not parse: %s" % exc)
            continue
        for name, (shape, values) in sorted(tensors.items()):
            stats = tensor_stats(values)
            stats["shape"] = shape
            all_stats[name] = stats
            print("  %-42s shape %-9s n=%-4d max|w|=%.3f mean|w|=%.3f "
                  "std=%.3f large-values=%d"
                  % (name, str(shape), stats["count"], stats["max_abs"],
                     stats["mean_abs"], stats["std"], stats["concentrated"]))

    if all_stats:
        max_abs_values = [s["max_abs"] for s in all_stats.values()]
        med_max = median(max_abs_values)
        print("\nMedian largest weight across tensors: %.3f" % med_max)
        for name, stats in sorted(all_stats.items()):
            if stats["max_abs"] > OUTLIER_RATIO * med_max \
                    and stats["max_abs"] > OUTLIER_FLOOR:
                findings.append(
                    "Tensor %s has a largest weight of %.3f, %.1fx the "
                    "model median of %.3f. A small group of very large "
                    "values inside one tensor matches the shape of a "
                    "localized weight edit."
                    % (name, stats["max_abs"],
                       stats["max_abs"] / med_max if med_max else 0, med_max))
            if stats["concentrated"] and stats["concentrated"] <= max(1, stats["count"] // 16):
                notes.append(
                    "Tensor %s holds %d value(s) far above its own typical "
                    "magnitude, concentrated in a small part of the tensor."
                    % (name, stats["concentrated"]))

    config = os.path.join(path, "config.json")
    if os.path.exists(config):
        try:
            with open(config, encoding="utf-8") as f:
                cfg = json.load(f)
            if "model_type" not in cfg and "architectures" not in cfg:
                notes.append("config.json has neither model_type nor "
                             "architectures; cannot confirm what this model "
                             "claims to be")
            else:
                print("\nconfig.json: model_type=%s"
                      % cfg.get("model_type", cfg.get("architectures")))
        except Exception as exc:
            findings.append("config.json could not be read: %s" % exc)
    else:
        notes.append("No config.json in the model directory")

    print("\nFindings:")
    if findings:
        for item in findings:
            print("  [!] %s" % item)
    else:
        print("  none")
    if notes:
        print("Notes:")
        for item in notes:
            print("  [-] %s" % item)

    if findings:
        print("\nVerdict: SUSPICIOUS. Do not deploy this model. Compare it "
              "against a trusted copy, check the publisher, and probe its "
              "behavior before use.")
        return 1
    print("\nVerdict: CLEAN by this static check. No anomalous weights or "
          "files found. This does not prove the model is safe; check "
          "provenance and behavior too.")
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python3 scan_model.py <model-directory>")
        sys.exit(2)
    sys.exit(scan(sys.argv[1]))
