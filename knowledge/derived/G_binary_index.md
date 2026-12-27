# 攻击技术 → 可用系统二进制（索引）


## Windows — LOLBAS（248 条目 / 61 个 ATT&CK ID）

- T1003: Createdump.exe, Rpcping.exe, Sqldumper.exe, Tttracer.exe, rdrleakdiag.exe
- T1003.001: Comsvcs.dll, Dump64.exe, DumpMinitool.exe, Sqldumper.exe, adplus.exe, rdrleakdiag.exe
- T1003.002: Reg.exe
- T1003.003: Diskshadow.exe, Esentutl.exe, dsdbutil.exe, ntdsutil.exe, wbadmin.exe
- T1027.013: Certutil.exe
- T1036: Diantz.exe, Makecab.exe, Msbuild.exe
- T1036.005: Colorcpl.exe
- T1040: Nmcap.exe, Pktmon.exe
- T1047: Mofcomp.exe, wbemtest.exe
- T1048: TestWindowRemoteAgent.exe
- T1048.003: Cmd.exe
- T1053.002: At.exe
- T1053.005: Schtasks.exe
- T1055: coregen.exe
- T1059: Dotnet.exe, Fsi.exe, FsiAnyCpu.exe
- T1059.001: Powershell.exe
- T1059.003: Cmd.exe
- T1070: Update.exe
- T1078: Cmdkey.exe
- T1105: AppInstaller.exe, Bcp.exe, Bitsadmin.exe, CertOC.exe, CertReq.exe, Certutil.exe, Cmd.exe, ConfigSecurityPolicy.exe, Desktopimgdownldr.exe, Diantz.exe, ECMangen.exe, Esentutl.exe, Excel.exe, Expand.exe, Extrac32.exe, Findstr.exe …
- T1113: Psr.exe
- T1127: AppCert.exe, AppLauncher.exe, Aspnet_Compiler.exe, Cdb.exe, Csc.exe, DbgSrv.exe, Devtoolslauncher.exe, Dxcap.exe, Ilasm.exe, IntelliTrace.exe, Jsc.exe, Mftrace.exe, Microsoft.NodejsTools.PressAnyKey.exe, Microsoft.Workflow.Compiler.exe, Mpiexec.exe, Ntsd.exe …
- T1127.001: Msbuild.exe
- T1127.002: Applaunch.exe, Dfshim.dll, Dfsvc.exe
- T1140: Certutil.exe
- T1187: Rpcping.exe
- T1202: Bash.exe, Conhost.exe, Diskshadow.exe, Explorer.exe, Forfiles.exe, Ftp.exe, Logger.exe, Msdt.exe, OpenConsole.exe, Pcalua.exe, Pcwrun.exe, Procdump.exe, Scriptrunner.exe, Sftp.exe, Unregmp2.exe, Vshadow.exe …
- T1216: CL_Invocation.ps1, CL_LoadAssembly.ps1, CL_Mutexverifiers.ps1, Launch-VsDevShell.ps1, Manage-bde.wsf, Pester.bat, UtilityFunctions.ps1, winrm.vbs
- T1216.001: Pubprn.vbs
- T1216.002: Syncappvpublishingserver.vbs
- T1218: AccCheckConsole.exe, AddinUtil.exe, AgentExecutor.exe, Appvlp.exe, Atbroker.exe, Bash.exe, Bginfo.exe, Bitsadmin.exe, CertOC.exe, Change.exe, CustomShellHost.exe, DefaultPack.EXE, Dotnet.exe, Extexport.exe, Fsutil.exe, Gpscript.exe …
- T1218.001: Hh.exe
- T1218.002: Control.exe
- T1218.003: Cmstp.exe
- T1218.004: Installutil.exe
- T1218.005: Mshta.exe
- T1218.007: AppCert.exe, Devinit.exe, Msiexec.exe
- T1218.008: Odbcconf.exe
- T1218.009: Regasm.exe, Regsvcs.exe
- T1218.010: Regsvr32.exe
- T1218.011: Advpack.dll, Desk.cpl, Ieadvpack.dll, Ieframe.dll, Mshtml.dll, Pcwutl.dll, Rundll32.exe, Setupapi.dll, Shdocvw.dll, Shell32.dll, Syssetup.dll, Url.dll, Zipfldr.dll
- T1218.012: Verclsid.exe
- T1218.013: Mavinject.exe
- T1218.014: Mmc.exe
- T1218.015: Mscopilot.exe, Mscopilot_proxy.exe, Msedge.exe, Teams.exe, msedge_proxy.exe, msedgewebview2.exe
- T1219.001: code.exe
- T1220: msxsl.exe, winrm.vbs
- T1485: Cipher.exe, Fsutil.exe
- T1490: Vssadmin.exe
- T1518.001: Wmic.exe
- T1543.003: Dnscmd.exe
- T1546.007: Netsh.exe
- T1547: Pnputil.exe, Update.exe
- T1548.002: ComputerDefaults.exe, Eudcedit.exe, Eventvwr.exe, Wsreset.exe, iscsicpl.exe, odbcad32.exe
- T1552.001: Findstr.exe
- T1562: Cipher.exe
- T1562.001: Fsutil.exe, fltMC.exe
- T1564: DeviceCredentialDeployment.exe, msxsl.exe
- T1564.004: Bitsadmin.exe, Certutil.exe, Cmd.exe, Cscript.exe, Diantz.exe, Esentutl.exe, Expand.exe, Extrac32.exe, Findstr.exe, Forfiles.exe, Makecab.exe, Mavinject.exe, MpCmdRun.exe, Print.exe, PrintBrm.exe, Reg.exe …
- T1564.006: wsb.exe
- T1567: ConfigSecurityPolicy.exe, DataSvcUtil.exe

## Linux — GTFOBins（11 类功能）

- shell: R, aa-exec, agetty, ansible-playbook, ansible-test, aoss, apt-get, arch-nspawn, ash, asterisk, at, autoconf, autoheader, autoreconf, bash, bconsole, borg, bpftrace, bundle, busctl …
- file-read: 7z, alpine, apache2, apache2ctl, ar, aria2c, arj, arp, as, ascii-xfr, ascii85, aspell, atobm, aws, base32, base58, base64, basenc, basez, bash …
- file-write: arj, ash, bash, check_log, cp, cpio, csh, csplit, csvtool, curl, dash, dd, dmidecode, docker, dos2unix, dosbox, ed, elvish, emacs, exiftool …
- inherit: apport-cli, apt-get, aptitude, aws, bashbug, batcat, bee, bundle, busctl, busybox, byebug, cargo, cowsay, cowthink, cpan, crash, crontab, dmesg, dpkg, dstat …
- upload: ab, bash, busybox, cancel, code, curl, finger, ftp, hping3, kubectl, lp, lua, nc, nginx, node, openssl, perl, php, python, restic …
- download: ab, aria2c, bash, code, curl, finger, ftp, jjs, jrunscript, julia, lua, lwp-download, nc, nginx, node, openssl, perl, php, python, ruby …
- command: acr, aria2c, at, crash, crontab, dnf, dnsmasq, fail2ban-client, fastfetch, fzf, less, m4, nohup, opencode, openvt, php, pkg, procmail, restic, rpm …
- reverse-shell: bash, busybox, code, gawk, go, jjs, jrunscript, julia, lua, nc, node, openssl, perl, php, python, ruby, socat, socket, tclsh, telnet …
- privilege-escalation: chattr, chmod, chown, cp, getent, install, ln, mount, mv, passwd, setcap, setfacl, unsquashfs, unzip
- library-load: bash, curl, ffmpeg, ldconfig, mysql, nginx, openssl, python, ruby, ssh-keygen, tclsh
- bind-shell: gawk, go, lua, nc, node, socat, socket