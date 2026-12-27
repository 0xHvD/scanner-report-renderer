# Examples

All made from simulated scanner data (no real directory, no real computer).

| Folder | Scanner run | Language |
| --- | --- | --- |
| `advanced-de/` | `AD-Security-Scanner.Advanced --simulate --language de` (160 checks, 13 audit areas) | German |
| `basic-en/` | `AD-Security-Scanner.Basic --simulate --language en` (85 checks, 6 audit areas) | English |
| `baseline-member-de/` | `Baseline-Security-Scanner --simulate --data-seed seed-server2022-member.json --benchmark cis-server2022` (343 settings, 22 areas) | German |
| `baseline-win11-en/` | `Baseline-Security-Scanner --simulate --data-seed seed-windows11.json --benchmark cis-win11` (419 settings, 23 areas, managed by MDM) | English |

Each folder has the findings file (format 4.0), report, technical appendix and dashboard. The baseline files come from an earlier catalog that the
legacy fixtures share; their explanations were updated to the texts of the scanner of December 27, 2026. Recreate one with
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
