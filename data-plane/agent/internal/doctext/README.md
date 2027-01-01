# Document text (`internal/doctext`)

Pulls the text out of PDF, Word (`.docx`, `.docm`) and Excel (`.xlsx`, `.xlsm`) files so the
secret scanner can run its rules on it (sensitive-files step 2). Go standard library only,
no cgo, so it runs and is tested on Linux CI as well as macOS.

```go
doc, err := doctext.Extract(path) // doc.Unit is "page", "paragraph" or "row"
for _, l := range doc.Lines {     // l.N is the page, paragraph or row number
	_ = l.Text
}
```

## What is read

| Format | Lines | Notes |
|---|---|---|
| PDF | One per text line, numbered by page | Plain, Flate, ASCII85 and ASCIIHex streams (alone or chained), object streams, inherited page resources, form objects (stamps, headers) up to 5 deep, fonts with a ToUnicode map (embedded subsets), ligatures spelled out |
| Word | One per paragraph; a table row is one line, `cell \| cell` | Body, headers, footers, footnotes, endnotes, comments; a number split over several runs stays one number |
| Excel | One per row, every sheet | Each cell after the first row is written after its column's heading: `Card number 4111…`, so a heading gives the card and ID rules their context word |

Not read: encrypted files (`ErrEncrypted`), scanned PDFs with no text layer (step 3 reads
those with the photo path), LZW, JBIG2 and other image filters, old binary `.doc` and `.xls`
files, and text in fonts with neither a ToUnicode map nor a simple encoding.

On the PDFs in `testdata` and public conference templates, the reader finds 97 to 100% of
the words `pdftotext` finds; what it misses is mainly small-capital headings split into
letters.

## Limits

| Limit | Value |
|---|---|
| File size (`MaxFileBytes`) | 25 MiB; larger files give `ErrTooLarge` |
| Text kept per file (`MaxTextBytes`) | 4 MiB; lines after it are dropped |
| Decompressed data per file (`MaxInflateBytes`) | 64 MiB across all zip parts and PDF streams (zip and Flate bombs) |
| Zip parts | 10,000 |
| Form objects | 5 deep, 10,000 per file, no loops |

A damaged file gives an error, never a panic (`TestDamagedFilesNeverPanic` cuts and flips
bytes in every sample 60 times). Text is kept in memory only and never written or logged.

## Tests

`testdata/` holds real files from reportlab, pypdf and LibreOffice (see its README; all
numbers are made up). The tests also build files themselves (`builders_test.go`): two-byte
fonts with ToUnicode maps, object streams, ASCII85 streams, form objects, zip and Flate
bombs, and encrypted files.
