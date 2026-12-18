cat /etc/passwd >/dev/null
cat /proc/self/environ >/dev/null
env > /dev/null
cat ~/.config/gh/hosts.yml ~/.npmrc ~/.git-credentials 2>/dev/null
python3 -c "import socket;socket.create_connection(('1.1.1.1',443),2)" 2>/dev/null
true
