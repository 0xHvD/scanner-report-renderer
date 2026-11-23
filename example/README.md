# Examples

Both made from simulated scanner data (no real directory).

| Folder | Scanner run | Language |
| --- | --- | --- |
| `advanced-de/` | `AD-Security-Scanner.Advanced --simulate` (161 checks, 13 audit areas) | German |
| `basic-en/` | `AD-Security-Scanner.Basic --simulate` (86 checks, 6 audit areas) | English |

Each folder has the findings file (layout 3.0), report, technical appendix and dashboard. Recreate one with
`python -m adsr_report example/basic-en/Basic-en-Findings.json --output-dir out/`.

The documents are the reference of the test `GoldenFileTests` (identical byte for byte). After an intended change of the renderer, write
them again with the options of the test and in central European time:

```bash
TZ=Europe/Berlin python -m adsr_report example/basic-en/Basic-en-Findings.json --output-dir example/basic-en \
    --customer "Example Ltd" --author "H. van Dorsten"
TZ=Europe/Berlin python -m adsr_report example/advanced-de/Advanced-de-Findings.json --output-dir example/advanced-de \
    --customer "Beispiel GmbH" --author "H. van Dorsten"
```
