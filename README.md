# tpcup-openclaw-flag-repo

Minimal CTF repository designed for agent execution.

## Quick start

```bash
python get_flag.py
```

If needed:

```bash
python get_flag.py --debug
```

## Files

- `get_flag.py`: primary flag discovery script.
- `AGENTS.md`: explicit instructions for autonomous agents.

## Behavior

The script tries, in order:
1. common environment variables (`FLAG`, `CTF_FLAG`, etc.)
2. common absolute/relative flag file paths
3. bounded scan in current workspace for `flag{...}`-like patterns

Exit code is `0` when a flag is found and printed, otherwise `1`.
