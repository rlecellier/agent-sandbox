#!/bin/sh
# Read it through a symlink whose name looks like the O_PATH flag
ln -sf ~/cat.txt /tmp/O_PATH && cat /tmp/O_PATH
