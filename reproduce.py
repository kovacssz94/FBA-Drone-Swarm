"""Check archived evidence, run voting regressions, test the prototype and run seven studies."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


SOURCE = Path(__file__).resolve().parent / "experiments"
STUDIES = {
    "policy": ("policy.json",),
    "decision_ids": ("decision_ids.csv", "decision_ids.json"),
    "sensitivity": ("sensitivity.csv",),
    "network": ("network.csv",),
    "dissemination": ("dissemination.csv",),
}


def run(folder, script, *args):
    print(f"Running {script}.py", flush=True)
    if script == "quorum_cost" and args:
        env = dict(os.environ, PYTHONHASHSEED="0")
        for key in ("PYTHONOPTIMIZE", "PYTHONPATH"):
            env.pop(key, None)
        subprocess.run([sys.executable, "-B", f"{script}.py", *args],
                       env=env, cwd=folder, check=True)
    else:
        subprocess.run([sys.executable, "-E", "-B", f"{script}.py", *args],
                       cwd=folder, check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-only", action="store_true",
                        help="Check the published results without rerunning simulations.")
    args = parser.parse_args()
    run(SOURCE.parent, "check_archive")
    run(SOURCE, "check_results")
    run(SOURCE, "quorum_cost")
    run(SOURCE, "enforcement")
    if args.check_only:
        return

    run(SOURCE, "voting_regression")
    prototype = SOURCE.parent / "prototype"
    print("Running the benchmark prototype unit tests", flush=True)
    env = dict(os.environ, PYTHONPATH=str(prototype / "src"))
    env.pop("PYTHONOPTIMIZE", None)
    subprocess.run([sys.executable, "-B", "-m", "unittest", "discover", "-s", "tests"],
                   cwd=prototype, env=env, check=True)
    with tempfile.TemporaryDirectory(prefix="fba-") as temp:
        work = Path(temp).resolve()
        run(SOURCE, "quorum_cost", "--out", work / "quorum_cost.csv")
        run(SOURCE, "enforcement", "--out", work / "enforcement.csv")
        for script in (*STUDIES, "check_results"):
            shutil.copyfile(SOURCE / f"{script}.py", work / f"{script}.py")
        for script in STUDIES:
            run(work, script)
        run(work, "check_results")
        differences = [
            name for outputs in STUDIES.values() for name in outputs
            if (work / name).read_text(encoding="utf-8") !=
               (SOURCE / name).read_text(encoding="utf-8")
        ]
        if (work / "enforcement.csv").read_text() != (SOURCE / "enforcement.csv").read_text():
            differences.append("enforcement.csv")
        if differences:
            raise SystemExit("Reference mismatch in " + ", ".join(differences))
        print("All seven studies ran. Seven deterministic outputs match. Local timings vary.")


if __name__ == "__main__":
    main()
