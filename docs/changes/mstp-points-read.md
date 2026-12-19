# Read a BACnet MS/TP controller's points

What changed: a new tool, `packets_mstp_points_read` (CLI `packets-mstp-points-read`), joins an MS/TP bus at an address you pick and reads one controller with ReadProperty, one request per token. It reads the device's name, vendor, model and versions, its object list, and each object's name, present value and (analog objects) units. It only reads and writes no property. The Who-Is tool now shares its ring handling.
Why: after Who-Is finds a controller, the next question is what points it has and their values.
How to change it back: nothing else uses this tool; don't call it.
PR: #1
