# data-plane

Collectors that run outside the control plane live here:

- **Device agent (phase 3, first), in `agent/`:** macOS agent that finds AI tools, maps the
  folders they can reach, and scans those folders for secrets on the device.
  See `docs/product/features/ai-device-exposure.md`.
- **Customer-hosted data plane (later):** cloud content scanning once file
  content is inspected. See `docs/product/features/cloud-discovery.md`.

All collectors follow the shared collector contract in
`docs/product/architecture-two-tracks.md`.
