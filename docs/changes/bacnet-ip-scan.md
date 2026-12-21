# Scan a BACnet/IP network, including devices behind a router

What changed: a new tool, `packets_bacnet_ip_scan` (CLI `packets-bacnet-ip-scan`), broadcasts a Who-Is to every network over BACnet/IP (and to a target address when given), lists the devices that answer, including ones behind a router with their network and address, and reads each one's name, vendor, model, versions and points. Requests to routed devices go through their router. It only reads and writes no property. The MS/TP tools now share the same point reader.
Why: controllers on ARCNET or MS/TP under a BACnet/IP router (such as an ALC ME-LGR200) can't be reached with the MS/TP adapter.
How to change it back: nothing else uses this tool; don't call it.
PR: #1
