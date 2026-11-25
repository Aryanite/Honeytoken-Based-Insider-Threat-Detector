# Paper Traceability Matrix

Maps every table, figure, and quantitative claim in `paper/` to its source file under `results/` and the exact reproducing command.

| Paper Element | Description | Source File (`results/`) | Reproducing Command |
|---|---|---|---|
| *Pending M6* | Ablation table, PR curves, latency/throughput, sensitivity check | `results/tables/*.csv`, `results/figures/*.png` | `python experiments/run_all.py --seeds 10` |
