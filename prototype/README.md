# Python benchmark prototype

The source and tests come from the Raspberry Pi distribution `fba_uav_prototype_v0.3.0.zip` (SHA-256 `fff5f09561686b79f32264e5c407d3b663beb1e5c609930edf7facf0640d54bd`). The extracted copy matched the archive. Its package metadata specifies 0.3.0, while the original `__init__.py` still reports 0.2.3. Both are preserved. The run metadata has no source revision hash, so the exact checkout used on the board cannot be established from the records alone.

The archived benchmark predates the revised protocol discussion. It covers the signed benchmark manifest, authenticated key exchange, protected navigation frames, quorum processing and structural replacement. The inputs represent already reconstructed keys and prevalidated evidence. The later recovery rules and identifier study are outside the original timing campaign. For the paper's symbolic models use the [separate K4 files](../proverif/).

## Run locally

From the repository root in the active Python 3.12 environment, set `$env:PYTHONPATH = (Resolve-Path ./prototype/src).Path` in PowerShell or `export PYTHONPATH="$PWD/prototype/src"` in a POSIX shell. Run

```sh
python -m unittest discover -s prototype/tests -v
python -m fba_uav.cli --slots 5
python -m fba_uav.benchmark --sizes 5 --quick --output prototype/results/local_quick
```

The top-level requirements cover the unit tests and core benchmark. Install `psutil` for process memory measurements. The original [dependency ranges](requirements.txt) include this optional package. Local timing depends on the system. Keep new outputs separate from the archived data.

## Measurement settings

The [Pi run](../results/raspi4b_run_01/) used Python 3.7.3, cryptography 2.6.1 and Raspbian 10.13 on ARMv7. These versions document the historical environment. The summary records the presence of psutil without its version. The original [board script](scripts/run_raspi_benchmark.sh) runs the tests and benchmark on the target system. Its output path is relative to this prototype directory. The corresponding parameters are

```sh
python -m fba_uav.benchmark --sizes 5 10 20 40 --warmup 10 --iterations 100 --scenario-iterations 30 --output prototype/results/new_run
```

There are eight operations with 100 observations and two scenarios with 30 observations at each size. The CSV records elapsed microseconds. The [archive checker](../check_archive.py) recomputes timing distributions with linearly interpolated percentiles and checks Tables 3–5. CPU batches, memory and serialized sizes are recorded in the JSON summary. The CSV alone cannot reconstruct those quantities.

The protected frame occupies 735 bytes in the archived run. The benchmark serializes the sequence number as decimal JSON after an adaptive CPU sampling loop. A three-digit sequence yields 735 bytes for this input and a four-digit sequence yields 736. Different processor speeds can therefore change this example size. The two consensus envelopes retain their measured sizes of 457 and 459 bytes.
