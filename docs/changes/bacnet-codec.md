# A read-only BACnet/IP codec for reading building controllers

What changed: a new crate, `craft-anything-bacnet`, builds Who-Is and ReadProperty requests and reads I-Am, ReadProperty answers, errors, rejects and aborts, from the open ASHRAE 135 standard. It opens no sockets and has no write services. Nothing in the app uses it yet; tools for the CLI, MCP server and desktop app come next.
Why: first step toward reading points, schedules and trend logs from BACnet controllers a user is authorized to access.
How to change it back: nothing uses it yet; remove the crate.
PR: pending
