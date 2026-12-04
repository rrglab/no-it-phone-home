# Agent entry point — no-it-phone-home

`niph.py` implements policy rendering and evaluation; `examples/` contains synthetic allowlist and flow fixtures. Read [README.md](README.md) for project scope.

## Verify locally

Use Python 3.11+ from a clean checkout. Run only the fixture commands below; report the exact revision, results and any skips.

```sh
python -m unittest -v
python niph.py render --policy examples/policy.json
```

## Boundaries

Run the offline `render` and `evaluate` paths only for verification. Do not run `install` or `remove` in onboarding or on any live machine: those commands change firewall state and can cause a lockout.
