//! The word tables: command names (dangerous ones, Windows tools, downloaders, names
//! the CRS list lacks, probes, wrappers, `reg` and `net` words) and the directories and
//! files wildcards resolve to.

/// Commands that give an attacker a shell, the network or code execution.
pub(super) const DANGEROUS: &[&str] = &[
    "sh", "bash", "dash", "zsh", "ksh", "csh", "tcsh", "ash", "fish", "busybox", "nc", "ncat",
    "netcat", "socat", "telnet", "curl", "wget", "lynx", "ftp", "tftp", "python", "perl", "ruby",
    "php", "lua", "node", "irb", "chmod", "chown", "rm", "mkfifo", "base64", "xxd", "gcc", "cc",
    "c89", "c99", "awk", "gawk", "nawk", "mawk", "nohup", "crontab", "sudo", "su", "eval", "exec",
    "dd", "nmap", "ssh", "scp", "cmd", "pwsh", "cscript", "wscript", "mshta", "certutil",
    "regsvr32", "rundll32", "wmic", "msiexec", "iex", "iwr", "irm",
];

/// The same for Windows names too long for the list above.
pub(super) const DANGEROUS_WINDOWS: &[&str] = &[
    "powershell",
    "bitsadmin",
    "invoke-expression",
    "invoke-webrequest",
    "invoke-restmethod",
];

/// Windows commands and PowerShell aliases that attackers run: the system tools of
/// "living off the land" and of Active Directory, script hosts, downloaders. Only names
/// that are not English words (`type`, `start` and `copy` are left out).
pub(super) const WINDOWS: &[&str] = &[
    "cmd", "pwsh", "cscript", "wscript", "mshta", "certutil", "regsvr32", "rundll32", "wmic",
    "msiexec", "regedit", "netsh", "schtasks", "tasklist", "taskkill", "ntdsutil", "vssadmin",
    "wevtutil", "bcdedit", "bcdboot", "dsquery", "dsget", "dsadd", "dsmod", "dsmove", "dsrm",
    "dsacls", "dsmgmt", "csvde", "ldifde", "nltest", "regasm", "regsvcs", "msbuild", "forfiles",
    "findstr", "icacls", "cacls", "takeown", "qwinsta", "quser", "esentutl", "makecab", "extrac32",
    "cmstp", "odbcconf", "pcalua", "reagentc", "iex", "iwr", "irm", "iwmi", "gwmi", "icm", "saps",
    "sajb",
];

/// The same for longer names: tools, and the PowerShell cmdlets attackers call.
pub(super) const WINDOWS_LONG: &[&str] = &[
    "powershell",
    "bitsadmin",
    "systeminfo",
    "installutil",
    "diskshadow",
    "mavinject",
    "invoke-expression",
    "invoke-webrequest",
    "invoke-restmethod",
    "invoke-command",
    "invoke-item",
    "invoke-wmimethod",
    "invoke-cimmethod",
    "start-process",
    "start-bitstransfer",
    "start-job",
    "new-object",
    "remove-item",
    "set-content",
    "add-content",
    "get-content",
    "out-file",
    "set-executionpolicy",
    "set-mppreference",
    "add-mppreference",
    "get-wmiobject",
    "get-ciminstance",
    "new-service",
    "set-itemproperty",
    "new-itemproperty",
    "register-scheduledtask",
    "import-module",
    "expand-archive",
    "copy-item",
    "stop-process",
];

/// Commands that fetch what a URL argument names (so the URL is the shell-shaped
/// argument: `;curl http://…`, `& mshta http://…`).
pub(super) const DOWNLOADERS: &[&str] = &[
    "curl",
    "wget",
    "lynx",
    "ftp",
    "tftp",
    "mshta",
    "certutil",
    "bitsadmin",
    "regsvr32",
    "msiexec",
    "iwr",
    "irm",
    "invoke-webrequest",
    "invoke-restmethod",
    "start-bitstransfer",
];

/// Extra command names not in the CRS list.
pub(super) const EXTRA: &[&str] = &[
    "cd", "whoami", "uname", "ifconfig", "busybox", "column", "bridge", "mkfifo", "chmod", "chown",
    "netcat", "socat", "python", "python2", "python3", "base32", "hostname", "printenv", "crontab",
    "nohup", "xargs", "touch", "mkdir", "chgrp", "wget", "zstdcat", "gunzip",
];

/// Directories a shell runs commands from, for wildcard paths (`/u?r/b?n/i?`).
pub(super) const BIN_DIRS: &[&[&str]] = &[
    &["bin"],
    &["sbin"],
    &["usr", "bin"],
    &["usr", "sbin"],
    &["usr", "local", "bin"],
    &["usr", "local", "sbin"],
];

/// The directories at the root of a Unix system (`/etc`, `/tmp`, `/dev/tcp/…`).
pub(super) const SYSTEM_DIRS: &[&str] = &[
    "etc", "tmp", "var", "dev", "proc", "bin", "sbin", "usr", "home", "root", "opt",
];

/// Files an attacker reads, for wildcard arguments (`/e*c/pa*wd`).
pub(super) const SENSITIVE_FILES: &[&str] = &[
    "/etc/passwd",
    "/etc/shadow",
    "/etc/group",
    "/etc/hosts",
    "/etc/hostname",
    "/etc/issue",
    "/etc/sudoers",
    "/proc/self/environ",
    "/proc/self/cmdline",
    "/proc/version",
    "/root/.bash_history",
    "/root/.ssh/id_rsa",
];

/// Command names that show the attacker something with no argument (`id`, `pwd`,
/// `uname`, `ipconfig`): what an injected command alone runs. Not one of the English
/// words on the command list (`more`, `top`, `date`, `watch`), nor a name of two letters
/// that also abbreviates a field (`ps`, `ip`, `cc`); `id` and `ls` are the exceptions
/// every probe list starts with.
pub(super) const PROBES: &[&str] = &[
    "id", "ls", "pwd", "dir", "env", "uname", "whoami", "hostname", "ifconfig", "ipconfig",
    "netstat", "printenv", "lsof", "arp",
];

/// Short commands an injection runs with arguments to read a file, list processes or
/// reach a host, besides the probes and the dangerous ones: in random text, which spells
/// other short names (`ss`, `ar`, `w`) between separators by chance, they count too.
pub(super) const READERS: &[&str] = &["cat", "tac", "od", "nl", "ps", "dig"];

/// Commands that run the command after them (with their own flags first).
pub(super) const WRAPPERS: &[&str] = &[
    "time", "watch", "nice", "nohup", "timeout", "sudo", "doas", "xargs", "stdbuf", "ionice",
    "strace", "ltrace", "exec", "command", "builtin", "busybox", "chroot", "setsid", "taskset",
    "flock", "unbuffer", "env",
];

/// What `reg` does to the registry (`reg add`, `reg save`, …).
pub(super) const REG_VERBS: &[&str] = &[
    "add", "delete", "query", "save", "restore", "load", "unload", "export", "import", "copy",
    "compare",
];

/// Subcommands of Windows' `net` (`net user`, `net view`, `net localgroup`).
pub(super) const NET_COMMANDS: &[&str] = &[
    "accounts",
    "computer",
    "config",
    "file",
    "group",
    "localgroup",
    "session",
    "share",
    "start",
    "statistics",
    "stop",
    "use",
    "user",
    "view",
];
