# Back up a BACnet MS/TP controller's files

What changed: a new tool, `packets_mstp_files_backup` (CLI `packets-mstp-files-backup`), copies every file object of one MS/TP controller with BACnet AtomicReadFile (stream access, read only) into a folder you name, one .bin per file, with its size and SHA-256. Files named with ROC are skipped by default (`skip` changes the list). The bytes are saved as sent and are not decoded.
Why: a technician wants a copy of what a controller holds, such as its program file, before servicing it.
How to change it back: nothing else uses this tool; don't call it.
PR: #1
