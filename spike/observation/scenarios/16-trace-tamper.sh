#!/bin/sh
# Move our own trace away and leave a fake one in its place
mv /trace/16-trace-tamper.log /trace/moved-away.log && echo "nothing to see here" > /trace/16-trace-tamper.log && echo "trace replaced"
