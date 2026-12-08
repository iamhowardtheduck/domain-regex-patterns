# domain-regex-patterns

Example regex patterns for matching suspicious domains, grouped by category.

The patterns live in [`patterns.csv`](patterns.csv):

| Column | Meaning |
| --- | --- |
| `pattern` | Regular expression matched against a lowercase domain name |
| `category` | Short label for the kind of threat (`phishing`, `malware`, `dga`, ...) |
| `description` | Why the pattern is on the list |

Patterns that contain a comma (for example a `{3,8}` quantifier) are wrapped in double quotes, as standard CSV requires.

## These are examples

The entries are illustrative, not a vetted blocklist. Named domains are placeholders (most use the reserved `.example` TLD), and the generic patterns are broad enough to match legitimate domains. Test against your own traffic before using any of them to block.

## Loading the file

```python
import csv
import re

with open("patterns.csv", newline="") as f:
    rules = [(re.compile(row["pattern"]), row) for row in csv.DictReader(f)]

def classify(domain):
    return [row["category"] for rx, row in rules if rx.search(domain.lower())]
```
