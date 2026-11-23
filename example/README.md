# Examples

All made from simulated scanner data (no real directory, no real computer).

| Folder | Scanner run | Language |
| --- | --- | --- |
| `advanced-de/` | `AD-Security-Scanner.Advanced --simulate --language de` (160 checks, 13 audit areas; layout 3.2) | German |
| `basic-en/` | `AD-Security-Scanner.Basic --simulate --language en` (85 checks, 6 audit areas; layout 3.2) | English |
| `baseline-member-de/` | `AD-Security-Scanner.Baseline --simulate --data-seed seed-server2022-member.json --benchmark cis-server2022` (343 settings, 22 areas) | German |
| `baseline-win11-en/` | `AD-Security-Scanner.Baseline --simulate --data-seed seed-windows11.json --benchmark cis-win11` (419 settings, 23 areas, managed by MDM) | English |

Each folder has the findings file (layout 3.2 for the Active Directory scanner, layout 1.2 for the baseline scanner), report, technical appendix and dashboard. Recreate one with
`python -m adsr_report example/basic-en/Basic-en-Findings.json --output-dir out/`.

The documents are the reference of the test `GoldenFileTests` (identical byte for byte). After an intended change of the renderer, write
them again with the options of the test and in central European time:

```bash
TZ=Europe/Berlin python -m adsr_report example/basic-en/Basic-en-Findings.json --output-dir example/basic-en \
    --customer "Example Ltd" --author "H. van Dorsten"
TZ=Europe/Berlin python -m adsr_report example/advanced-de/Advanced-de-Findings.json --output-dir example/advanced-de \
    --customer "Beispiel GmbH" --author "H. van Dorsten"
TZ=Europe/Berlin python -m adsr_report example/baseline-member-de/Baseline-de-Findings.json --output-dir example/baseline-member-de \
    --customer "Beispiel GmbH" --author "H. van Dorsten"
TZ=Europe/Berlin python -m adsr_report example/baseline-win11-en/Baseline-en-Findings.json --output-dir example/baseline-win11-en \
    --customer "Example Ltd" --author "H. van Dorsten"
```
