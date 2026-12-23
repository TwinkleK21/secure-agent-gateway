# Experiments

Reproduces E1, E3 and E4 from the paper plan:

- **E1 scripted attacks:** one attack per class, and which gateway check stops it. Includes one attack the gateway is not meant to stop (an allowed tool with allowed arguments).
- **E3 latency:** cost per call of the gateway, building up the pipeline one check at a time (10,000 calls each).
- **E4 concurrency:** the run budget under 20, 100 and 1,000 parallel threads (20 trials each).

```bash
PYTHONPATH=. python3 experiments/run_experiments.py
```

Prints a summary and writes `experiments/results.json`. Numbers depend on the machine; the committed results came from a 2-core Linux machine with Python 3.13. The attacks are written by the author, not by an adaptive adversary.
