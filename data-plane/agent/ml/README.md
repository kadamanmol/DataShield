# datashield-ml: the on-device model helper

A small Swift program that runs Apple's on-device language model for the DataShield agent
(AI layer parts A1 and A2). The agent starts it, sends one JSON request per line on stdin and
reads one JSON answer per line on stdout; `main.swift` documents the protocol.

- **A2, unclear secrets:** a verdict (real, example, test or unsure) and a reason, for a broad
  password or secret finding. The helper never sees the value, only its shape.
- **A1, confidential documents:** one label (payroll, medical, personal-data, legal, hr,
  financial, business or none) and a confidence, from a file name and the first 6,000
  characters of its text.

Answers come from fixed lists through Apple's guided generation, so text in a file can't make
the helper answer anything else. Each request gets a new model session. Nothing is written to
disk or sent over the network.

## Needs

Apple silicon (M1 or later) with macOS 26 or later, and Apple Intelligence turned on (it is
always on from macOS 27). On other Macs the helper reports the model as unavailable and the
agent scans with its rules alone. Building needs Xcode 26 or later.

## Build and install

```sh
cd data-plane/agent/ml
swift build -c release
cp .build/release/datashield-ml ../datashield-ml   # next to the datashield-agent binary
```

The agent looks for `datashield-ml` next to its own binary, or at the path in
`DATASHIELD_ML_HELPER`. `"ai": false` in the agent's settings file turns the AI checks off.

## Try it

```sh
printf '%s\n' '{"id":1,"op":"status"}' \
  '{"id":2,"op":"label","name":"notes.txt","text":"Shopping list: eggs, milk"}' | .build/release/datashield-ml
```

This helper is not built in CI: GitHub's macOS runners may lack Xcode 26 or Apple
Intelligence. The agent's Go tests use a stand-in helper instead.
