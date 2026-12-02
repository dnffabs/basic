"""The M7 output must contain the targets exercised by these small programs."""

import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from bpa.calls import run_m7


SOURCES = Path(__file__).resolve().parent / "fixtures/sources"


@unittest.skipUnless(all(shutil.which(tool) for tool in ("gcc", "objdump", "souffle")),
                     "requires GCC, objdump and Souffle")
class CallResolutionTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def analyze(self, source, *options):
        binary, output = self.root / "program", self.root / "analysis"
        build = subprocess.run(["gcc", "-g", *options, str(SOURCES / source), "-o", str(binary)],
                               text=True, capture_output=True)
        if "-m32" in options and build.returncode and any(
                marker in build.stderr for marker in ("cannot find", "skipping incompatible")):
            self.skipTest("the installed GCC lacks 32-bit linker inputs")
        self.assertEqual(build.returncode, 0, build.stderr)
        manifest = run_m7(binary, output)
        self.assertTrue(manifest["converged"])
        directory = output / "m7" / manifest["results_dir"]
        rounds = json.loads((directory / "iterations.json").read_text())["rounds"]
        self.assertEqual(len(rounds), manifest["iterations"])
        for field in ("new_call_edges", "new_tail_edges", "new_opaque_sites"):
            self.assertEqual(rounds[-1][field], [])
        graph = json.loads((directory / "call_graph.json").read_text())
        sites = json.loads((directory / "indirect_calls.json").read_text())["sites"]
        symbols = {s["name"]: s["elf_address"] for s in json.loads((output / "m1/binary.json").read_text())["symbols"]}
        return binary, graph, sites, symbols

    def assert_callbacks(self, *options):
        binary, graph, sites, symbols = self.analyze("m7_callbacks.c", "-O0", "-fPIE", "-pie", *options)
        self.assertEqual(subprocess.run([binary]).returncode, 20)
        self.assertEqual(subprocess.run([binary, "left"]).returncode, 18)
        indirect = [e for e in graph["edges"] if e["kind"] == "call" and e["indirect"]]
        cascade = [e for e in indirect if symbols["cascade"] in e["callers"]]
        self.assertEqual([(e["target_name"], e["first_seen_round"]) for e in cascade],
                         [("make_callback", 1), ("result", 2)])
        dispatch = [e for e in indirect if symbols["dispatch"] in e["callers"]]
        self.assertEqual({e["target_name"] for e in dispatch}, {"left", "right"})
        dispatch_site, = {e["site"] for e in dispatch}
        info = next(site for site in sites if site["site"] == dispatch_site)
        self.assertEqual(set(info["targets"]), {symbols["left"], symbols["right"]})
        self.compare_demand(binary)

    def compare_demand(self, binary):
        full_output, demand_output = self.root / "analysis", self.root / "demand"
        full = json.loads((full_output / "m7/manifest.json").read_text())
        demand = run_m7(binary, demand_output, m3_path=full_output / "m3", m4_path=full_output / "m4",
                        demand_driven=True)
        self.assertEqual(demand["analysis_scope"], "call-targets")
        for name in ("call_graph.json", "indirect_calls.json", "iterations.json"):
            self.assertEqual(demand["files"][name], full["files"][name], name)
        return (full_output / "m7" / full["results_dir"], demand_output / "m7" / demand["results_dir"])

    def test_pie_callbacks_x64(self):
        self.assert_callbacks()

    def test_pie_callbacks_x86(self):
        self.assert_callbacks("-m32")

    def test_demand_prunes_reads_unrelated_to_the_call_target(self):
        source = self.root / "unrelated_reads.c"
        source.write_text("""
        static int target(void) { return 7; }
        static int (*volatile callback)(void);
        static volatile int data[] = {1, 2, 3, 4};
        int main(void) {
            callback = target;
            int sum = data[0] + data[1] + data[2] + data[3];
            return callback() + sum;
        }
        """)
        binary, _, sites, symbols = self.analyze(source, "-O0", "-fPIE", "-pie")
        self.assertEqual(subprocess.run([binary]).returncode, 17)
        self.assertTrue(any(site["targets"] == [symbols["target"]] for site in sites))
        full, demand = self.compare_demand(binary)

        def loads(directory):
            manifest = json.loads((directory / "m6/manifest.json").read_text())
            facts = directory / "m6" / manifest["facts_dir"] / "access_target.facts"
            return {tuple(row[:3]) for line in facts.read_text().splitlines()
                    if (row := line.split("\t"))[1] == "load"}

        self.assertTrue(loads(demand) < loads(full))

    def test_round_reuse_matches_full_recomputation(self):
        source = self.root / "with_independent_function.c"
        source.write_text((SOURCES / "m7_callbacks.c").read_text() + """
        static volatile int cell;
        int independent(int x) { cell = x; return cell; }
        """)
        binary, _, _, _ = self.analyze(source, "-O0", "-fPIE", "-pie")
        cached = self.root / "analysis"
        full = self.root / "full"
        fresh = run_m7(binary, full, m3_path=cached / "m3", m4_path=cached / "m4", reuse_rounds=False)
        report = json.loads((cached / "m7/manifest.json").read_text())
        rounds = report["round_reuse"]
        self.assertGreaterEqual(len(rounds), 3)
        for stage in ("m5", "m6"):
            self.assertEqual(rounds[0][stage]["reused"], 0)
            self.assertTrue(any(row[stage]["reused"] > 0 for row in rounds[1:]))
            self.assertTrue(any(row[stage]["solved"] > 0 for row in rounds[1:]))
        left = cached / "m7" / report["results_dir"]
        right = full / "m7" / fresh["results_dir"]
        for name in ("call_graph.json", "indirect_calls.json", "iterations.json"):
            self.assertEqual((left / name).read_bytes(), (right / name).read_bytes(), name)
        for stage in ("m5", "m6"):
            directories = []
            for published in (left / stage, right / stage):
                metadata = json.loads((published / "manifest.json").read_text())
                directories.append(published / metadata["facts_dir"])
            for relation in directories[0].glob("*.facts"):
                self.assertEqual(sorted(relation.read_text().splitlines()),
                                 sorted((directories[1] / relation.name).read_text().splitlines()),
                                 relation.name)

    def test_tail_return_reaches_original_caller(self):
        binary, graph, sites, symbols = self.analyze("m7_tail.S", "-nostdlib", "-no-pie")
        self.assertEqual(subprocess.run([binary]).returncode, 9)
        tails = {(e["site"], e["target_name"], e["first_seen_round"])
                 for e in graph["edges"] if e["kind"] == "tail_call"}
        self.assertEqual(tails, {(symbols["direct_tail"], "indirect_tail", 0),
                                 (symbols["indirect_tail"], "make_result", 1)})
        final_call = next(site for site in sites if site["site"] == symbols["after_tail"])
        self.assertEqual(final_call["targets"], [symbols["tail_result"]])
        self.assertTrue(any(row["continuation"] == symbols["after_tail"]
                            and row["return_block"] == symbols["make_result"] for row in graph["return_links"]))
        self.compare_demand(binary)


if __name__ == "__main__":
    unittest.main()
