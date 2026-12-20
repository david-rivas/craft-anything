# Scan a BACnet MS/TP bus in one command

What changed: a new tool, `packets_mstp_scan` (CLI `packets-mstp-scan`), finds an MS/TP bus's speed by listening at each speed, picks a free address just above a master it heard, sends Who-Is to every network, and reads every controller that answers (name, vendor, model, versions, and its points with names, values and units). Speed and address can still be given. It only reads and writes no property. `packets_mstp_points_read` now shares the same bus session code.
Why: plugging into a controller whose speed, address and device number are unknown took three commands.
How to change it back: nothing else uses this tool; don't call it.
PR: #1
