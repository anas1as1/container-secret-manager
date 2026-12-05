"""Render thesis figures from the recorded benchmark samples."""

import argparse
import csv
import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.ticker import MaxNLocator


def save(fig, directory, name):
    for extension in ("svg", "png"):
        fig.savefig(directory / f"{name}.{extension}", dpi=320, facecolor="white", bbox_inches="tight")
    plt.close(fig)


def new_axes():
    fig, axis = plt.subplots(figsize=(7.1, 3.75), layout="constrained")
    axis.spines[["top", "right"]].set_visible(False)
    axis.grid(axis="y", alpha=0.25)
    axis.set_axisbelow(True)
    return fig, axis


def plot(directory):
    with directory.joinpath("secret-latency.csv").open(newline="") as stream:
        rows = list(csv.DictReader(stream))
    summary = json.loads(directory.joinpath("summary.json").read_text())["http"]
    output = directory / "charts"
    output.mkdir(exist_ok=True)
    successful = [row for row in rows if row["outcome"] == "ok"]
    values = [int(row["elapsed_ns"]) / 1e6 for row in successful]
    errors = [row for row in rows if row["outcome"] != "ok"]
    p95 = summary["primary"]["p95_ms"]
    plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10, "svg.fonttype": "path"})

    fig, axis = new_axes()
    axis.scatter([int(row["request"]) for row in successful], values, s=12, color="#345a72",
                 label="Успешные запросы")
    if errors:
        axis.scatter([int(row["request"]) for row in errors],
                     [int(row["elapsed_ns"]) / 1e6 for row in errors],
                     marker="x", color="#a13e39", label="Ошибки")
    axis.axhline(p95, color="#67533f", linestyle="--", label=f"p95 · {p95:.2f} мс")
    axis.set(title="Время получения секрета", xlabel="Порядковый номер запроса", ylabel="Задержка, мс")
    axis.legend(frameon=False)
    save(fig, output, "latency-sequence")

    fig, axis = new_axes()
    axis.hist(values, bins="auto", color="#7596a8", edgecolor="white")
    axis.axvline(summary["primary"]["median_ms"], color="#313131", label="Медиана")
    axis.axvline(p95, color="#67533f", linestyle="--", label="p95")
    axis.set(title="Распределение задержек успешных запросов",
             xlabel="Задержка, мс", ylabel="Количество запросов")
    axis.yaxis.set_major_locator(MaxNLocator(integer=True))
    axis.legend(frameon=False)
    save(fig, output, "latency-distribution")

    cases = sorted((item for label, item in summary.items() if label.startswith("size_")),
                   key=lambda item: item["secret_bytes"])
    if cases and all(case["ok"] for case in cases):
        labels = [str(case["secret_bytes"]) for case in cases]
        fig, axis = new_axes()
        axis.plot(labels, [case["median_ms"] for case in cases], "o-", color="#345a72", label="Медиана")
        axis.plot(labels, [case["p95_ms"] for case in cases], "s--", color="#67533f", label="p95")
        axis.set(title="Задержка при разных размерах секрета",
                 xlabel="Размер секрета, байт", ylabel="Задержка, мс")
        axis.legend(frameon=False)
        save(fig, output, "latency-by-size")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="directory with the recorded CSV and summary.json")
    plot(parser.parse_args().directory)
