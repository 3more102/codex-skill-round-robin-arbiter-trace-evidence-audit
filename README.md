# Codex round-robin arbiter trace evidence audit

Original offline skill checks explicit cyclic priority and accepted-only pointer update evidence for finite arbiter observations.

## Run (POSIX, Python 3)

```sh
git clone https://github.com/3more102/codex-skill-round-robin-arbiter-trace-evidence-audit.git
cd codex-skill-round-robin-arbiter-trace-evidence-audit
python3 .agents/skills/round-robin-arbiter-trace-evidence-audit/scripts/audit.py examples/pass.json
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -v
```

See [schema and limits](.agents/skills/round-robin-arbiter-trace-evidence-audit/references/schema.md). All examples synthetic; exit 0 PASS, 1 FAIL, 2 REVIEW, 3 INVALID.

## Install for a local repository

From the clone directory choose the target repository skill location. Do not overwrite an existing skill.

```sh
DEST=/absolute/path/to/your/repository/.agents/skills
mkdir -p "$DEST"
test ! -e "$DEST/round-robin-arbiter-trace-evidence-audit" && test ! -L "$DEST/round-robin-arbiter-trace-evidence-audit" && cp -R .agents/skills/round-robin-arbiter-trace-evidence-audit "$DEST/"
```

Ask Codex to use `$round-robin-arbiter-trace-evidence-audit` on admitted local evidence. No live agent invocation, stall locking, fairness proof, CDC or hardware validation claimed.
