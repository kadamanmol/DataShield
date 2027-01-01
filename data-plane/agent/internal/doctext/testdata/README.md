# Sample documents for the doctext tests

Real files from common tools, so the readers are tested on what people actually keep. Every
number in them is made up: the card number passes the Luhn check and the Aadhaar number passes
the Verhoeff check, but neither belongs to anyone.

| File | Made with |
|---|---|
| `reportlab-subset-font.pdf` | reportlab with an embedded TrueType subset (two-byte codes and a ToUnicode map) |
| `pypdf-compressed.pdf` | a reportlab file rewritten by pypdf with compressed content streams |
| `encrypted.pdf` | the same file locked with a password by pypdf |
| `libreoffice.pdf` | a python-docx file (with a table and a header) exported by LibreOffice |
| `libreoffice.docx` | the same file saved again by LibreOffice |
| `libreoffice.xlsx` | an openpyxl workbook (two sheets, a card number as text and as a number) saved by LibreOffice |

The tests build other files themselves (see `builders_test.go`).
