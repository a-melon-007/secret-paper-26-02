#!/usr/bin/env python3

import argparse
import json
import re
from pathlib import Path


DEFAULT_DATASET_DIR = Path(__file__).resolve().parent / "datasets"
SIZE_PATTERN = re.compile(r"^(data|func)_(\d+)\.txt$")


def parse_args():
    parser = argparse.ArgumentParser(
        description=(
            "Convert vn-mife benchmark datasets into JSON objects with "
            '"x" (data) and "w" (function).'
        )
    )
    parser.add_argument(
        "dataset_dir",
        type=Path,
        nargs="?",
        default=DEFAULT_DATASET_DIR,
        help="Directory containing data_<size>.txt and func_<size>.txt files.",
    )
    parser.add_argument(
        "output_dir",
        type=Path,
        nargs="?",
        default=None,
        help="Directory for the converted JSON files. Defaults to <dataset-dir>/converted.",
    )
    parser.add_argument(
        "--sizes",
        type=int,
        nargs="*",
        default=None,
        help="Optional subset of dataset sizes to convert, e.g. --sizes 100 1000.",
    )
    return parser.parse_args()


def read_matrix(path: Path):
    rows = []
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            stripped = line.strip()
            if not stripped:
                continue
            row = [int(token.strip().rstrip(",")) for token in stripped.split()]
            rows.append(row)
    return rows


def format_payload(payload):
    def format_matrix(name, matrix):
        lines = [f'    "{name}": [']
        for index, row in enumerate(matrix):
            suffix = "," if index < len(matrix) - 1 else ""
            lines.append(f"        {json.dumps(row)}{suffix}")
        lines.append("    ]")
        return lines

    lines = ["{"]
    lines.extend(format_matrix("x", payload["x"]))
    lines[-1] += ","
    lines.extend(format_matrix("w", payload["w"]))
    lines.append("}")
    return "\n".join(lines) + "\n"


def collect_sizes(dataset_dir: Path):
    data_sizes = set()
    func_sizes = set()

    for path in dataset_dir.iterdir():
        match = SIZE_PATTERN.match(path.name)
        if not match:
            continue
        kind, size = match.group(1), int(match.group(2))
        if kind == "data":
            data_sizes.add(size)
        else:
            func_sizes.add(size)

    missing_data = sorted(func_sizes - data_sizes)
    missing_func = sorted(data_sizes - func_sizes)
    if missing_data or missing_func:
        problems = []
        if missing_data:
            problems.append(f"missing data files for sizes {missing_data}")
        if missing_func:
            problems.append(f"missing func files for sizes {missing_func}")
        raise ValueError(", ".join(problems))

    return sorted(data_sizes)


def main():
    args = parse_args()
    dataset_dir = args.dataset_dir.resolve()
    output_dir = (args.output_dir or (dataset_dir / "converted")).resolve()

    if not dataset_dir.is_dir():
        raise ValueError(f"Dataset directory does not exist: {dataset_dir}")

    sizes = collect_sizes(dataset_dir)
    if args.sizes is not None:
        wanted = set(args.sizes)
        sizes = [size for size in sizes if size in wanted]

    output_dir.mkdir(parents=True, exist_ok=True)

    for size in sizes:
        data_path = dataset_dir / f"data_{size}.txt"
        func_path = dataset_dir / f"func_{size}.txt"

        payload = {
            "x": read_matrix(data_path),
            "w": read_matrix(func_path),
        }

        output_path = output_dir / f"dataset_{size}.json"
        with output_path.open("w", encoding="utf-8") as handle:
            handle.write(format_payload(payload))

        print(f"converted size={size} -> {output_path}")


if __name__ == "__main__":
    main()
