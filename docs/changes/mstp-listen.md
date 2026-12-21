# Listen to a BACnet MS/TP bus through a USB to RS-485 adapter

What changed: two new tools, `packets_serial_ports_list` and `packets_mstp_listen` (CLI `packets-mstp-listen`). The listener opens a serial port at an MS/TP baud rate for up to 120 seconds and reports the masters passing the token, the stations sending data, frame counts, CRC errors and the devices that announced themselves with I-Am. It never sends a byte, so it cannot take the token or change a controller. The `craft-anything-bacnet` crate gains MS/TP framing with both CRCs.
Why: reading building controllers wired on MS/TP needs the bus first; listening is the safe first step before any station that sends.
How to change it back: nothing else uses these tools; don't call them.
PR: #1
