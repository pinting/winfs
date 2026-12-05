# Licence similarity audit

`check` is a small, self-contained Go utility that looks for copied or ported C/C++ code across projects with different open-source licences (such as AGPL-3.0, LGPL-3.0, LGPL-2.1-or-later, and GPL-2.0-only). It builds on Dick Grune's `sim_c` (Similarity Tester, `legal/bin/sim_c`, BSD-3-Clause), with the upstream source in `legal/sim/`.

```bash
make build      # builds bin/sim_c and ./check (also default `make`)
make run        # runs default audit configured in config.go
make clean      # removes bin/, ./check, and object files
```
