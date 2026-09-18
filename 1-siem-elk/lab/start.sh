#!/bin/sh
set -eu
# Authentication messages are produced by a real sshd in this isolated container.
printf 'module(load="imuxsock")\nauth,authpriv.* /var/log/auth.log\n' > /etc/rsyslog.conf
rsyslogd
/usr/sbin/sshd -o PasswordAuthentication=yes -o UsePAM=yes
sh /usr/local/bin/exercise-lab
exec tail -f /var/log/auth.log
