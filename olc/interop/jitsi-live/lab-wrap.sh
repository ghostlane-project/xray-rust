#!/bin/sh
# LAB ONLY (lab/jitsi-live-upload-*): never lands.
# lab-wrap.sh <program> [args...]: <program> in the cgroup olclab, whose
# sockets lab-netem.sh marks. The shell moves itself, then execs: the pid,
# the pipes and the signals are the program's.
echo $$ | sudo -n tee /sys/fs/cgroup/olclab/cgroup.procs >/dev/null || exit 97
exec "$@"
