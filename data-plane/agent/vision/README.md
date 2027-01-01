# datashield-vision: the photo text reader

A small Swift program that reads the text in photos (JPG, PNG, HEIC, WebP, TIFF) and in the
first pages of scanned PDFs with Apple's Vision framework, on the Mac, for the DataShield
agent (sensitive files step 3). The agent starts it, sends one JSON request per line on stdin
and reads one JSON answer per line on stdout; `main.swift` documents the protocol.

The recognised text goes back to the agent in memory, where the card, Aadhaar, PAN and
passport rules run on it. Neither the helper nor the agent writes the text anywhere; the
agent caches only each photo's findings. The helper has no network access of its own.

Photos smaller than 300 by 200 pixels are skipped, and large photos are read at up to 4,000
pixels on the long side. The agent skips photos over 25 MB and the Photos library.

## Needs

macOS 13 or later (Intel or Apple silicon). Building needs Xcode or the Command Line Tools.

## Build and install

```sh
cd data-plane/agent/vision
swift build -c release
cp .build/release/datashield-vision ../datashield-vision   # next to the datashield-agent binary
```

The agent looks for `datashield-vision` next to its own binary, or at the path in
`DATASHIELD_VISION_HELPER`. `"scan": {"skip_photos": true}` in the agent's settings file turns
photo reading off.

## Check it on the fake home

```sh
python3 ../../../synthetic-environment/device/build_fixture.py /tmp/fx
DATASHIELD_VISION_HELPER=$PWD/.build/release/datashield-vision \
  go test -count=1 -v -run TestRealVisionFixture ../internal/secrets
```

The macOS CI job builds the helper and runs this check; a miss shows in the log without
failing the job for now.
