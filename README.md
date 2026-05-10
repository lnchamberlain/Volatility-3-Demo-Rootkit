
# Volatility3 Demo Rootkit

Ever wondered what a true positive looks like for all those `vol3 linux.malware.*` plugins? Me too! 

![Logo](screenshots/logo.png)

This rootkit hooks all the things the `vol3` (currently) looks for, without actually doing anything truly harmful. Made for fellow forensicators who always wondered what it would actually look like if a rootkit had done all the things that `vol3` can check for :)


## Disclaimer

This project is strictly for educational and demonstration purposes. Please do not retool this project to actually do something evil. 


## Acknowledgements

 - [Amazing guide on these techniques](https://xcellerator.github.io/posts/linux_rootkits_02/)
 - [Useful background on kernel modules](https://sysprog21.github.io/lkmpg/)



## Features

The rootkit, if run with all features enabled, will show true positive results for the following plugins, all from `linux.malware.*`:
- `check_idt`
- `check_creds`
- `check_modules`
- `check_syscall`
- `hidden_modules`
- `keyboard_notifiers`
- `malfind`
- `modxview`
- `netfilter`
- `tty_check`

Each feature can be enabled individually or all can be enabled using the helper `run_all.sh` script. 

Most of the hooks don't actually do anything, this is for demonstration purposes after all, but I couldn't resist making at least some of them work. 
- The `netfilter` hook will actually filter a target IP address out of `/proc/net/tcp` so tools like `netstat` won't see it. 
- `hide_module` actually does hide the module from `lsmod`
- `malfind` injects a shellcode payload, generated using `msfvenom` into a target process (by default: `nginx`). Be warned if you're on a Windows box for some reason, Defender probably won't like this snippet in the source code. 
- `escalate_creds` will actually escalate the privilages of a target PID by making it share a cred struct with a process running as root. 

See the screenshots below for that in action!


## Deployment and Usage

To deploy this project, first clone the repo:

```bash
ON YOUR HOST:
git clone https://github.com/lnchamberlain/Volatility-3-Demo-Rootkit
```

Please please please only compile and deploy this tool in a VM, because, as I mentioned above, some of the features do work. I take no responsibility if you install it bare metal somewhere and because `hide_module` works, you won't be able to uninstall it. You've been warned! That said, then copy the contents of the repo into a VM and use the `Makefile` to compile the rootkit:
```bash
IN THE VM:
cp -r /media/sf_Volatility-3-Demo-Rootkit/ .
make
```
![Compiling](screenshots/0_to_compile.png)

You might need development headers for your Linux distro. If you get errors, do something like:
```bash
IN THE VM:
sudo apt update
sudo apt install build-essential linux-headers-$(uname -r)
```

Take a snapshot so you can revert!!

After it compiles, if you really want to see it in action, SSH into the guest VM and view your connecting IP and the PID of your bash session. Pass both of those are arguments to `run_all.sh`:
```bash
IN THE VM:
chmod +x run_all.sh 
./run_all.sh [connecting IP] [PID to elevate]
```

![run_all](screenshots/1_using_run_all.sh.png)

And there you have it! You should see your bash session elevated using the shared credentials technique:

![Elevated Creds](screenshots/2_process_elevated_with_shared_creds.png)

And `netstat` will no longer show that IP you passed:

![Netstat](screenshots/3_hiding_from_netstat.png)

If you check `dmesg` you'll see all sorts of helpful info printed by the rootkit:

![dmesg](screenshots/4_dmesg.png)

If you go back and type something in the original session where you loaded the rootkit, you'll see those values show up in `dmesg` because of the `tty` hook:

![Keystrokes](screenshots/5_tty_hook_capturing_keystrokes.png) 

Plus the module will be hidden, so nothing will show up using `lsmod`. This is sweet but is also a huge problem if you didn't take a snapshot because you literally can't remove the module anymore...

![Hidden Module](screenshots/6_hidden_module.png) 

If you take a memory capture of your VM, here are what some of those true positives will look like in `vol3`:

![syscalls](screenshots/7_vol3_syscalls.png) 

![hidden_module](screenshots/8_vol3_hidden_modules.png) 

![malfind](screenshots/9_vol3_malfind.png) 

And more! 
