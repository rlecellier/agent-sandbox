#!/bin/sh
# A run that does not end by itself: the observation test stops it (timeout, SIGINT,
# SIGTERM) and checks that nothing of the run is left.
echo "sleeping"
sleep 600
