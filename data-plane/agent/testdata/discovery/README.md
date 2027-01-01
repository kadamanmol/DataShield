# Discovery test homes

Each folder holds a fake macOS home (`<case>/home`) with AI tool config files. The tests copy it
to a temporary folder and replace `@HOME@` in every file with that folder's path, so configs can
hold absolute paths. Every value under `env`, `headers`, URL paths and queries, and unknown args
is a placeholder (not a secret); the tests assert none of them ever reaches the report.

`cursor-workspaces` holds only what Cursor itself writes: `workspaceStorage/<id>/workspace.json`
files (a percent-encoded `folder` URI, a `workspace` URI to a `.code-workspace` file with
comments and trailing commas, a remote URI, malformed JSON, a folder and a workspace file that no
longer exist, an empty window, a value of the wrong type). No project folders are passed in.

`windows` is a Windows home (`%APPDATA%` = `AppData\Roaming`). Its files use four placeholders:
`@HOME@` (the home as written inside a JSON string, `C:\\Users\\dana`), `@HOME_FWD@`
(`C:/Users/dana`, as Claude Code writes project keys), `@HOME_URI@` (`c%3A/Users/dana`, as in
Cursor's file URIs) and `@HOME_DOCKER@` (`/c/Users/dana`, as Docker Desktop accepts it). On Linux
and macOS the tests read it through a simulated Windows (Windows paths, files under a temporary
folder standing for the drives); on Windows, from a real temporary folder.

`linux` is a Linux home (`~/.config`); it also holds a Mac config under `Library/` that must be
ignored there. All other homes are laid out as on a Mac.
