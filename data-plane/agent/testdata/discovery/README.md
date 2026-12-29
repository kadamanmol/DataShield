# Discovery test homes

Each folder holds a fake macOS home (`<case>/home`) with AI tool config files. The tests copy it
to a temporary folder and replace `@HOME@` in every file with that folder's path, so configs can
hold absolute paths. Every value under `env`, `headers`, URL paths and queries, and unknown args
is a placeholder (not a secret); the tests assert none of them ever reaches the report.
