# MS/TP reads show what file and program a controller has loaded

What changed: `packets_mstp_points_read` and `packets_mstp_scan` also read file objects' description, file type, size and modification date, and program objects' description, "instance of" and program state (idle, loading, running, waiting, halted, unloading). For example, these properties can hold the name of the DDC file a controller has loaded.
Why: a technician wants to know which program file a controller is running.
How to change it back: no switch; these are extra read-only requests per file or program object.
PR: #1
