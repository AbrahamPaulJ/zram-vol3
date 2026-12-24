# This file is Copyright 2026 the zram-vol3 authors and licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""Renders docs/paper.md to docs/paper.pdf: python-markdown to HTML, then headless Chrome.

Needs ``pip install markdown`` and Google Chrome (path below, or set ``CHROME``).

Usage: python tools/render_paper.py docs/paper.md docs/paper.pdf
"""

import os
import subprocess
import sys
import tempfile

import markdown

src, out = sys.argv[1], sys.argv[2]
with open(src, encoding="utf-8") as f:
    text = f.read()
body = markdown.markdown(text, extensions=["tables", "fenced_code", "sane_lists"])
css = """
@page { size: A4; margin: 18mm 16mm; }
body { font-family: Georgia, 'Times New Roman', serif; font-size: 10.5pt; line-height: 1.4; color: #111; }
h1 { font-size: 18pt; margin-bottom: 4pt; }
h2 { font-size: 13.5pt; margin-top: 16pt; border-bottom: 1px solid #999; }
h3 { font-size: 11.5pt; margin-top: 12pt; }
h1, h2, h3 { break-after: avoid; }
code { font-family: Consolas, 'Courier New', monospace; font-size: 8.8pt; }
pre { background: #f4f4f4; padding: 6pt; font-size: 7.6pt; line-height: 1.25; white-space: pre-wrap;
      word-break: break-all; page-break-inside: avoid; }
pre code { font-size: 7.6pt; }
table { border-collapse: collapse; margin: 6pt 0; font-size: 8.4pt; page-break-inside: avoid; }
th, td { border: 1px solid #aaa; padding: 2pt 4pt; vertical-align: top; }
th { background: #eee; }
td code { word-break: break-all; }
a { color: #124; }
"""
html = f"<!DOCTYPE html><html><head><meta charset='utf-8'><title>Reading compressed swap: zram support for Volatility 3</title><style>{css}</style></head><body>{body}</body></html>"
tmp = tempfile.mkdtemp()
page = os.path.join(tmp, "paper.html")
with open(page, "w", encoding="utf-8") as f:
    f.write(html)
chrome = os.environ.get(
    "CHROME", r"C:\Program Files\Google\Chrome\Application\chrome.exe"
)
subprocess.run(
    [
        chrome,
        "--headless=new",
        "--disable-gpu",
        f"--user-data-dir={os.path.join(tmp, 'profile')}",
        "--no-pdf-header-footer",
        f"--print-to-pdf={os.path.abspath(out)}",
        "file:///" + page.replace("\\", "/"),
    ],
    check=True,
    timeout=120,
)
print(out, os.path.getsize(out))
