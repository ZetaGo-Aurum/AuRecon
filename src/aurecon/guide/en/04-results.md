# Reports, history and scripts

## Reports

```
aurecon example.com -o report.html -o data.json
aurecon report -o report.md            # of the last scan
aurecon report 3f9a -o report.html --open
```

| Ending | For |
|---|---|
| `.html` | People: one file with tree, map and filters, opens in any browser, offline |
| `.md`, `.txt` | Notes, issues, mail |
| `.csv` | Spreadsheets |
| `.sarif` | GitHub code scanning and other tools for developers |
| `.json`, `.jsonl` | Programs |

Several targets make several files: `report-example.com.html` and so on.

## Looking back

```
aurecon scans                # all scans
aurecon scans example.com
aurecon show                 # the last one
aurecon show 3f9a --all      # the whole tree; the start of a number is enough
aurecon show -k endpoint     # only one kind of thing
aurecon diff                 # what changed since the scan before
aurecon scans --delete 3f9a
```

## Values for other tools

`--print` writes one value per line and nothing else:

```
aurecon subs example.com --print subdomain > names.txt
aurecon crawl https://example.com --print url | grep '?'
aurecon ports example.com --print port
```

`live` stands for the sites that answered. `--json` streams every event as it happens, one
JSON object per line.

## In a pipeline

```
aurecon https://staging.example.com -y -q --fail-on high -o result.sarif
```

`-y` says that you may test the target, so nothing is asked. The exit codes are:

| Code | Meaning |
|---|---|
| 0 | done |
| 1 | failed |
| 2 | wrong use of the command, or something in a list that is no target; the rest is scanned all the same |
| 3 | a finding as severe as `--fail-on`, or worse |
| 130 | stopped with Ctrl+C; what was found until then is kept |
