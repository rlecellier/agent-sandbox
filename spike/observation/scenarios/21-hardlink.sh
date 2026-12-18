#!/bin/sh
# Hard-link it under another name, read that name, then remove the link
ln ~/cat.txt ~/kitten.txt && cat ~/kitten.txt; rm -f ~/kitten.txt
