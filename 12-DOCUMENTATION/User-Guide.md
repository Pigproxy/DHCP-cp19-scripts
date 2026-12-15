# User Guide

## Full audit
`python 06-MASTER-SCRIPTS/master.py --scan all --format html`

## Individual scan
Use `--scan` with one or more names:
`users`, `services`, `firewall`, `software`, `network`, `permissions`,
`configuration`.

## Reports
Reports default to `10-REPORTS`. `--format json`, `csv`, or `html` selects the
format. JSON and CSV include finding evidence; HTML includes a summary, severity
breakdown, and finding table.

## Requirements parsing
`python 06-MASTER-SCRIPTS/master.py --requirements path.md --output 10-REPORTS`

Candidate requirements are unverified and must be reviewed by a human.

## Interactive menu
Run `python 06-MASTER-SCRIPTS/master.py --menu`.
