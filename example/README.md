# Examples

Both made from simulated scanner data (no real directory).

| Folder | Scanner run | Language |
| --- | --- | --- |
| `advanced-de/` | `AD-Security-Scanner.Advanced --simulate` (161 checks, 13 audit areas) | German |
| `basic-en/` | `AD-Security-Scanner.Basic --simulate` (86 checks, 6 audit areas) | English |

Each folder has the findings file, report, technical appendix and dashboard. Recreate one with
`python -m adsr_report example/basic-en/Basic-en-Findings.json --output-dir out/`.
