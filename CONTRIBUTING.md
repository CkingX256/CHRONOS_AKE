# Contributing

Changes should preserve the protocol's canonical field order, domain-separation labels, UDP object limit, durable-state ordering, and evidence classifications.

Before submitting a change:

```bash
python -m compileall -q reference mininet scripts tests
python -W error -m pytest -q tests
python formal/tamarin/formal_exact_checker.py
python reference/generate_test_vectors.py
python formal/tamarin/generate_qer_f1.py
```

Generated protocol vectors and the generated QER theory must remain deterministic. Any protocol or Tamarin-model change requires a complete rerun of all three positive theories, all four negative controls, and affected implementation or network experiments. Do not describe a negative-control attack as an attack on the full protocol.

Pull requests should state:

1. the protocol, implementation, model, or documentation surface changed;
2. the threat-model assumptions affected;
3. the exact commands executed;
4. the resulting exit codes and artifact hashes; and
5. whether full raw network evidence is available separately.
