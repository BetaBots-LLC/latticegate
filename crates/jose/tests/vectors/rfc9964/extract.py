#!/usr/bin/env python3
"""Re-extracts appendix-a1-jose.json from the text of RFC 9964.

Usage:
    curl -sSfo rfc9964.txt https://www.rfc-editor.org/rfc/rfc9964.txt
    python3 -I extract.py rfc9964.txt > appendix-a1-jose.json.new
    cmp appendix-a1-jose.json appendix-a1-jose.json.new

The three examples of Appendix A.1 (Figures 3, 4 and 5) are JSON objects
whose string values are wrapped across lines without escaping. None of the
values contains whitespace (they are hex or base64url), so removing every
whitespace character restores them exactly.
"""

import json
import re
import sys


def main(path: str) -> None:
    text = open(path, encoding="utf-8").read()
    # rindex: the first occurrences are in the table of contents.
    section = text[text.rindex("A.1.  JOSE") : text.rindex("A.2.  COSE")]
    parts = re.split(r"\n\s*Figure \d+: (ML_DSA_\d+)\s*\n", section)
    examples = {}
    for index in range(1, len(parts), 2):
        name, body = parts[index], parts[index - 1]
        start, end = body.index("{"), body.rindex("}")
        examples[name] = json.loads(re.sub(r"\s+", "", body[start : end + 1]))
    json.dump(examples, sys.stdout, indent=1)


if __name__ == "__main__":
    main(sys.argv[1])
