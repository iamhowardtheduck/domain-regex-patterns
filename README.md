# domain-regex-patterns

Example regex patterns for matching suspicious domains, grouped by category.

The patterns live in [`patterns.csv`](patterns.csv):

| Column | Meaning |
| --- | --- |
| `pattern` | Regular expression matched against a lowercase domain name |
| `category` | Short label for the kind of threat (`phishing`, `malware`, `dga`, ...) |
| `description` | Why the pattern is on the list |
| `severity` | `low`, `medium` or `high`, to rank matches |
| `enabled` | `true` or `false`; `false` switches an entry off without deleting it |
| `expires` | Optional `YYYY-MM-DD` date after which the entry is ignored; blank means it never expires |

An entry is skipped on the day after its `expires` date.

Patterns that contain a comma (for example a `{3,8}` quantifier) are wrapped in double quotes, as standard CSV requires.

## These are examples

The entries are illustrative, not a vetted blocklist. Named domains are placeholders (most use the reserved `.example` TLD), and the generic patterns are broad enough to match legitimate domains. Test against your own traffic before using any of them to block.

## Loading the file

```python
import csv
import re
from datetime import date

RANK = {"low": 0, "medium": 1, "high": 2}

def active(row, today=None):
    today = today or date.today()
    if row["enabled"] != "true":
        return False
    return not row["expires"] or date.fromisoformat(row["expires"]) >= today

with open("patterns.csv", newline="") as f:
    rules = [(re.compile(row["pattern"]), row) for row in csv.DictReader(f) if active(row)]

def classify(domain):
    """Matching rules for a domain, highest severity first."""
    hits = [row for rx, row in rules if rx.search(domain.lower())]
    return sorted(hits, key=lambda row: RANK[row["severity"]], reverse=True)
```
