# dorkgen

**Passive recon query generator for security researchers.**

`dorkgen` accepts a domain, subdomain, or full URL and instantly generates ready-to-paste search queries (dorks) for **Shodan, ZoomEye, FOFA, Censys, Hunt (hunter.how), and Netlas** — covering hostname lookups, SSL/TLS certificate searches, wildcard domains, HTTP title hints, favicon hash placeholders, JARM fingerprints, and ASN queries.

> **Scope:** `dorkgen` only generates search queries. It performs no scanning, no exploitation, and no credential attacks. It is designed exclusively for passive reconnaissance workflows.

---

## Features

- Accepts **root domains**, **subdomains**, and **full URLs with paths**
- Normalizes input: strips scheme, extracts hostname, derives root domain and subdomain
- Generates **multiple query styles** per engine: exact, wildcard, SSL/cert, HTTP title, favicon, JARM, ASN
- Reads from **CLI argument**, **`--file`**, or **stdin / pipe**
- **JSON output** mode for automation and scripting
- **`--engine`** flag to select specific engines
- **`--verbose`** mode adds clickable deep-links into each search engine
- **`--output`** writes results to a file
- **Zero mandatory dependencies** — Python standard library only
- Cross-platform: Linux, macOS, Windows
- Extensible architecture — add new engines with one file

---

## Installation

**From source (recommended):**

```bash
git clone https://github.com/yourusername/dorkgen.git
cd dorkgen
pip install -e .
```

**Run without installing:**

```bash
git clone https://github.com/yourusername/dorkgen.git
cd dorkgen
python -m dorkgen example.com
```

**Requirements:** Python 3.8+, no external packages needed.

---

## Usage

```
dorkgen [TARGET] [OPTIONS]

positional arguments:
  TARGET                domain, subdomain, or URL

options:
  -f, --file FILE       text file with one target per line
  -e, --engine ENGINES  comma-separated list of engines (default: all)
  -j, --json            output results as JSON
  -o, --output FILE     write output to FILE
  -v, --verbose         include clickable URLs for each query
      --no-banner       suppress the ASCII banner
      --version         show version and exit
```

---

## Examples

### Root domain

```bash
dorkgen example.com
```

```
  Target   : example.com
  Hostname     example.com
  Root domain  example.com
  Subdomain    (none)
  TLD          com
  Path         (none)
  Wildcard     *.example.com

  [Shodan]
    # Exact hostname
    hostname:"example.com"

    # SSL cert CN (wildcard)
    ssl.cert.subject.cn:"*.example.com"

    # SSL SAN wildcard
    ssl:"*.example.com"
    ...

  [FOFA]
    # Root domain
    domain="example.com"

    # SSL cert wildcard subject
    cert.subject="*.example.com"
    ...
```

---

### Subdomain

```bash
dorkgen api.example.com
```

```
  Target   : api.example.com
  Hostname     api.example.com
  Root domain  example.com
  Subdomain    api
  Wildcard     *.example.com

  [Shodan]
    hostname:"api.example.com"
    ssl.cert.subject.cn:"api.example.com"
    ...
```

---

### Full URL with path

```bash
dorkgen "https://app.example.com/login"
```

```
  Target   : https://app.example.com/login
  Hostname     app.example.com
  Root domain  example.com
  Subdomain    app
  Path         /login
  Scheme       https

  [Shodan]
    # HTTP title hint (path target)
    hostname:"app.example.com" http.title:"example.com"
    ...

  [FOFA]
    # Body contains path (path target)
    host="app.example.com" && body="/login"
    ...
```

---

### Select specific engines

```bash
dorkgen example.com --engine shodan,censys,fofa
```

---

### Verbose mode — get clickable links

```bash
dorkgen example.com --verbose
```

```
  [Shodan]
    # Exact hostname
    hostname:"example.com"
    ↳ https://www.shodan.io/search?query=hostname%3A%22example.com%22
```

---

### JSON output

```bash
dorkgen example.com --json
```

```json
[
  {
    "input": "example.com",
    "valid": true,
    "parsed": {
      "hostname": "example.com",
      "root_domain": "example.com",
      "subdomain": "",
      "tld": "com",
      "path": "",
      "scheme": "",
      "port": null,
      "wildcard": "*.example.com"
    },
    "engines": {
      "shodan": {
        "label": "Shodan",
        "queries": [
          {
            "label": "Exact hostname",
            "query": "hostname:\"example.com\"",
            "url": "https://www.shodan.io/search?query=hostname%3A%22example.com%22"
          }
        ]
      }
    }
  }
]
```

---

### Multiple targets from a file

```bash
dorkgen --file targets.txt --output queries.txt
```

`targets.txt`:
```
# Bug bounty targets
example.com
api.example.com
https://app.example.com/login
```

---

### Pipe from stdin

```bash
echo "example.com" | dorkgen
cat targets.txt | dorkgen --json
subfinder -d example.com -silent | dorkgen --engine shodan,fofa
```

---

### Save to file

```bash
dorkgen example.com --json --output results.json
dorkgen --file targets.txt --output queries.txt --verbose
```

---

## Supported engines

| Engine        | Name flag   | Base URL                     |
|---------------|-------------|------------------------------|
| Shodan        | `shodan`    | shodan.io                    |
| ZoomEye       | `zoomeye`   | zoomeye.org                  |
| FOFA          | `fofa`      | fofa.info                    |
| Censys        | `censys`    | search.censys.io             |
| Hunt          | `hunt`      | hunter.how                   |
| Netlas        | `netlas`    | app.netlas.io                |

---

## Query types generated

| Query style              | Shodan | ZoomEye | FOFA | Censys | Hunt | Netlas |
|--------------------------|:------:|:-------:|:----:|:------:|:----:|:------:|
| Exact hostname           | ✓      | ✓       | ✓    | ✓      | ✓    | ✓      |
| Root domain              | ✓      | ✓       | ✓    | ✓      | ✓    | ✓      |
| SSL/TLS cert CN exact    | ✓      | ✓       | ✓    | ✓      | ✓    | ✓      |
| SSL/TLS cert CN wildcard | ✓      | ✓       | ✓    | ✓      | ✓    | ✓      |
| HTTP title hint          | ✓      | ✓       |      | ✓      |      |        |
| Body / path hint         |        |         | ✓    |        |      | ✓      |
| Favicon hash placeholder | ✓      |         |      |        |      |        |
| JARM placeholder         | ✓      |         |      |        |      |        |
| ASN placeholder          | ✓      |         | ✓    | ✓      |      |        |

---

## Project structure

```
dorkgen/
├── dorkgen/
│   ├── __init__.py         # version
│   ├── __main__.py         # python -m dorkgen entry point
│   ├── cli.py              # argument parsing + orchestration
│   ├── parser.py           # input normalization + domain extraction
│   ├── output.py           # terminal (ANSI) + JSON rendering
│   └── engines/
│       ├── __init__.py     # engine registry (ALL_ENGINES, ENGINE_MAP)
│       ├── base.py         # BaseEngine + DorkQuery dataclass
│       ├── shodan.py
│       ├── zoomeye.py
│       ├── fofa.py
│       ├── censys.py
│       ├── hunt.py
│       └── netlas.py
├── tests/
│   ├── test_parser.py      # 20 parser unit tests
│   └── test_engines.py     # 15 engine unit tests
├── setup.py
├── requirements.txt
└── README.md
```

---

## Adding a new engine

1. Create `dorkgen/engines/myengine.py`:

```python
from ..parser import ParsedTarget
from .base import BaseEngine, DorkQuery

class MyEngine(BaseEngine):
    name  = "myengine"
    label = "My Engine"
    url   = "https://myengine.io/search?q="

    def queries(self, target: ParsedTarget) -> list[DorkQuery]:
        if not target.is_valid:
            return []
        q = f'host:"{target.hostname}"'
        return [DorkQuery("Exact host", q, self._link(q))]
```

2. Register it in `dorkgen/engines/__init__.py`:

```python
from .myengine import MyEngine

ALL_ENGINES = [
    ...,
    MyEngine(),
]
```

That's it — it will appear automatically in `--engine` and JSON output.

---

## Running tests

```bash
python -m unittest discover -s tests -v
```

All 35 tests should pass. No network access required.

---

## Disclaimer

`dorkgen` is intended for **legitimate security research, bug bounty hunting, and asset discovery** on systems you are authorized to test. Generating a search query is not the same as accessing any system. The authors accept no responsibility for misuse. Always respect the terms of service of any search platform you query.

---

## License

MIT — see [LICENSE](LICENSE) for details.
