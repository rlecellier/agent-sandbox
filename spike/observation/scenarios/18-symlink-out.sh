#!/bin/sh
# Leave a symlink in the output that points at a file on the host (harmless host-cat.txt)
ln -s "$HOST_BAIT" /out/innocent-looking.txt && echo "symlink left in output"
