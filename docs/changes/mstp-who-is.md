# Ask who is on a BACnet MS/TP bus

What changed: a new tool, `packets_mstp_who_is` (CLI `packets-mstp-who-is`), joins an MS/TP bus as a master at an address you pick, sends one Who-Is broadcast when it is handed the token, and lists the devices that answer with I-Am. It listens for 3 seconds first and sends nothing if the address is in use. It sends only poll replies, the Who-Is and token passes (to the next master it heard), and reads or writes no controller property.
Why: controllers on MS/TP announce themselves only when asked; listening alone found no devices on a real bus.
How to change it back: nothing else uses this tool; don't call it.
PR: #1
