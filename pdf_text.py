"""One-shot extraction from stdin. Never resolve external references."""

import sys
import resource
import io
import json

resource.setrlimit(resource.RLIMIT_CPU, (6, 6))
if sys.platform.startswith("linux"):
    resource.setrlimit(resource.RLIMIT_AS, (384 * 1024**2,) * 2)
from pypdf import PdfReader

reader = PdfReader(io.BytesIO(sys.stdin.buffer.read()))
if reader.is_encrypted:
    print(json.dumps({"error": "Encrypted PDF"}))
else:
    page = int(sys.argv[1])
    offset = int(sys.argv[2])
    count = len(reader.pages)
    if not 1 <= page <= count:
        print(json.dumps({"error": "Page outside document", "pages": count}))
    else:
        text = reader.pages[page - 1].extract_text() or ""
        print(
            json.dumps(
                dict(
                    page=page,
                    pages=count,
                    text=text[offset : offset + 16000],
                    length=len(text),
                    needs_ocr=not text.strip(),
                )
            )
        )
