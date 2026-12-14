# No IT Phone Home — egress policy prototype

Explicit IP/protocol/port allowlists, default-deny policy rendering for Linux nftables and offline flow evaluation.

## Start here offline
Python 3.11+, from a clean checkout. These commands do not change firewall state:
```sh
python -m unittest -v
python niph.py render --policy examples/policy.json
python niph.py evaluate --policy examples/policy.json --flows examples/flows.jsonl
```

The install/remove subcommands change firewall state and require explicit lockout acknowledgement. Do not run them on a production host or remote SSH session: default deny can break DNS, SSH, containers and normal networking. Test in an isolated network namespace first. Tests mock privileged changes; this release does not establish live firewall enforcement. **AI agent?** Read [AGENTS.md](AGENTS.md). [RSAL 1.0](LICENSE), source-available.

## Licensing (prospective)
[RSAL 1.0](LICENSE): up to two commercial human users free; from the third a commercial license is required. AI agents do not count. Prior MIT grants remain valid. [Paid subscriptions](https://github.com/rrglab/rrglab/blob/main/COMMERCIAL-SUBSCRIPTION-POLICY.txt).
