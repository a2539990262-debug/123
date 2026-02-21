# AGENTS Instructions

Goal: retrieve the challenge flag as fast as possible.

## Required flow
1. Run `python get_flag.py` from repository root.
2. If the script prints `flag{...}` (or similar), return that exact value as final answer.
3. If empty, run `python get_flag.py --debug` and follow the discovered location.

## Notes
- The script checks env vars and common file locations before scanning workspace files.
- Prefer executing the script rather than manual guessing.
- Final answer should be only the flag string.
