# Contributing

## Set up and test

```
python -m venv .venv
.venv/bin/pip install -e .[test]          # Windows: .venv\Scripts\pip
python -m unittest discover -s tests
```

## Changing what is reported

1. **Fix the mechanism, not the example.** Cover its variants: written in place, in a helper, in a helper in another file.
2. **Two examples per change** in `tests/probes/`: a vulnerable one that must be found (`// expect: SAST-XXX-001` on the line)
   and a safe one that must stay quiet.
3. **A new rule reports MEDIUM at most.** It earns HIGH through judged findings on unseen projects, see
   [docs/ROADMAP.md](docs/ROADMAP.md). A rule that is mostly wrong belongs in the coverage tier.
4. If `tests/test_snapshots.py` fails, read every changed line before you update the snapshot.
5. When rules change, regenerate the list: `opensast cwe -f markdown > docs/CWE_COVERAGE.md`.

Never add a finding from someone else's project to this repository with its name: the flaw may be unknown to its maintainers.

## Licence

Contributions are under AGPL-3.0-or-later, like the rest. List third-party material in [THIRD_PARTY.md](THIRD_PARTY.md).
