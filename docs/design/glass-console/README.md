# Glass console: web app design

The chosen visual direction for the DataShield web app, as design mockups. Nothing here is wired to the backend, and all names and numbers are invented sample data (the company "Northmere Logistics").

| File | Screen |
| --- | --- |
| `Overview.dc.html` | What needs attention first (new, the app has no such page yet) |
| `Console.dc.html` | AI access: orb, AI tools, and the folders and files each can reach |
| `Findings.dc.html` | Risks and secrets AI can reach, with the fix panel |
| `Fixes.dc.html` | Fix queue |
| `Devices.dc.html` | Laptops, add a device, revoke a device |
| `Cloud.dc.html` | AWS accounts, connect flow, account details |
| `Activity.dc.html` | What the MCP proxy logged, redacted or blocked |
| `SignIn.dc.html` | Sign in (mockup only) |

## Viewing

These are Claude Design source files. They load a `support.js` runtime that the design canvas provides and that is not in this repository, so opening one straight in a browser does not render it. View and play them on the canvas: <https://claude.ai/artifact/ShLe92N2VADvMo3LfdidoA> (private to its owner unless shared).

## Before building into `frontend/`

- Overview is a new page.
- Findings and Activity cover all devices together. The app shows them per device, so organisation-wide views need API support.
- The screens have not been checked in a real browser for text fit, motion performance or phone layout.
