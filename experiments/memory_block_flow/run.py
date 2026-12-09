"""Run the frozen BPA-X comparison on a prepared 32-bit BPA-X facts directory."""

import argparse
from collections import defaultdict
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
from time import perf_counter


HERE = Path(__file__).resolve().parent
TARGETS = "icall_target.facts"
POINT_FACTS = {"ab_point.facts", "ab_entry.facts", "ab_exit.facts", "ab_local.facts"}


def rows(directory, name):
    with (directory / f"{name}.facts").open(encoding="utf-8") as stream:
        for line in stream:
            yield line.rstrip("\n").split("\t")


def write_rows(directory, name, values):
    with (directory / f"{name}.facts").open("w", encoding="utf-8") as stream:
        for row in sorted(values):
            print(*row, sep="\t", file=stream)


def prepare_points(facts, output):
    """Order pointer-width memory operations and connect them within each basic block."""
    orders = defaultdict(set)
    load_expressions = {expr for expr, width, _ in rows(facts, "get_mem_vex_exp") if width == "32"}
    for pc, order, _, expression, _ in rows(facts, "set_tmp_reg_vex"):
        if expression in load_expressions:
            orders[int(pc)].add(int(order))
    for pc, order, width, _, _ in rows(facts, "set_mem_vex"):
        if width == "32":
            orders[int(pc)].add(int(order))
    for relation in ("edge", "inter_succ", "bb_addr_bound"):
        for start, end in rows(facts, relation):
            orders.setdefault(int(start), set())
            orders.setdefault(int(end), set())
    for pc, *_ in rows(facts, "jumps"):
        orders.setdefault(int(pc), set())

    instructions = defaultdict(set)
    for block, pc in rows(facts, "bb_addr_bound_instr"):
        instructions[int(block)].add(int(pc))

    points, intra = [], set()
    entries, exits = {}, {}
    for pc, group in sorted(orders.items()):
        first = len(points) + 1
        for order in sorted(group or {0}):
            points.append((pc, order, len(points) + 1))
        entries[pc], exits[pc] = first, len(points)
        intra.update((point, point + 1) for point in range(first, exits[pc]))
    for locations in instructions.values():
        anchors = sorted(locations & entries.keys())
        intra.update((exits[a], entries[b]) for a, b in zip(anchors, anchors[1:]))

    write_rows(output, "ab_point", points)
    write_rows(output, "ab_entry", entries.items())
    write_rows(output, "ab_exit", exits.items())
    write_rows(output, "ab_local", intra)


def prepare_rules(work):
    rules = work / "rules"
    shutil.copytree(HERE / "rules", rules)
    fixed = rules / "fixed-point"
    instruction_rules = fixed / "vset_by_instr.dl"
    prefix, marker, _ = instruction_rules.read_text(encoding="utf-8").partition("// LOADS")
    if not marker:
        raise ValueError("The fixed BPA-X rules are missing the load/store section")
    instruction_rules.write_text(prefix + '\n#include "flow.dl"\n', encoding="utf-8")
    shutil.copyfile(HERE / "flow.dl", fixed / "flow.dl")
    main = fixed / "main.dl"
    coarse = fixed / "main-coarse.dl"
    coarse.write_text("#define AB_FLOW_DISABLED\n" + main.read_text(encoding="utf-8"), encoding="utf-8")
    return {
        "original": HERE / "rules/fixed-point/main.dl",
        "coarse": coarse,
        "flow": main,
    }


def run(facts, output, souffle, mode):
    output.mkdir(parents=True, exist_ok=True)
    modes = ("original", "coarse", "flow") if mode == "compare" else ("flow",)
    summary = {"architecture": "X86", "jobs": 1, "modes": {}}
    with tempfile.TemporaryDirectory(prefix=".memory-block-flow-", dir=output) as scratch:
        work = Path(scratch)
        inputs = work / "facts"
        inputs.mkdir()
        for path in facts.glob("*.facts"):
            if path.name not in POINT_FACTS:
                (inputs / path.name).symlink_to(path.resolve())
        prepare_points(facts, inputs)
        rules = prepare_rules(work)
        candidates = {}
        for name in modes:
            result = work / name
            result.mkdir()
            start = perf_counter()
            subprocess.run(
                [souffle, "-j", "1", "--macro=X86", "-F", str(inputs), "-D", str(result), str(rules[name])],
                check=True,
            )
            elapsed = perf_counter() - start
            edges = {tuple(map(int, line.split())) for line in (result / TARGETS).read_text().splitlines()}
            candidates[name] = edges
            summary["modes"][name] = {"seconds": elapsed, "edges": len(edges),
                                      "sites": len({site for site, _ in edges})}
        if mode == "compare":
            summary["coarse_matches_original"] = candidates["coarse"] == candidates["original"]
        for name, edges in candidates.items():
            destination = output / name
            destination.mkdir(exist_ok=True)
            write_rows(destination, "icall_target", edges)
    (output / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("facts", type=Path, help="BPA-X build/facts after fixed-point preprocessing")
    parser.add_argument("output", type=Path)
    parser.add_argument("--mode", choices=("flow", "compare"), default="flow")
    parser.add_argument("--souffle", default="souffle")
    args = parser.parse_args()
    run(args.facts, args.output.resolve(), args.souffle, args.mode)


if __name__ == "__main__":
    main()
