"""Shared detection primitives. All quantifiers around wildcards are bounded to avoid backtracking blow-ups."""
import re


def _c(p: str) -> re.Pattern:
    return re.compile(p, re.I)


SENSITIVE_PATH = _c(
    r"(\.ssh[/\\]+(id_rsa|id_ed25519|id_ecdsa|id_dsa)\b|[/\\~]\.ssh[/\\]?($|[\"'\s])|^\.ssh$|\.aws[/\\]+credentials"
    r"|\.config[/\\]+gcloud|accessTokens\.json|\.kube[/\\]+config\b|\.docker[/\\]+config\.json|\.netrc\b|\.pypirc\b"
    r"|\.git-credentials|\bLogin Data\b|[/\\]Local State\b|cookies\.sqlite|\blogins\.json|\bkey[34]\.db\b"
    r"|[/\\]Network[/\\]+Cookies\b|[/\\](Default|Profile \d)[/\\]+Cookies\b|\bwallet\.dat\b|\.ethereum[/\\]+keystore"
    r"|\.electrum\b|[/\\]Exodus[/\\]|nkbihfbeogaeaoehlefnkodbefgpgknn|\.password-store\b|\.gnupg[/\\]|/etc/shadow\b"
    r"|Local Storage[/\\]+leveldb|Library[/\\]+Keychains)")

BULK_ENV = _c(r"(JSON\.stringify\(\s*process\.env\s*\)|\bprintenv\b\s*(\||>)|(^|[;&|]\s*)env\s*(\||>)"
              r"|Get-ChildItem\s+env:|\bgci\s+env:|GetEnvironmentVariables\(\)|os\.Environ\(\))")

NET_SEND = _c(
    r"(\bcurl\b[^\n]{0,300}?\s(-d|--data(-binary|-raw|-urlencode)?|-F|--form|-T|--upload-file)[\s=@\"']"
    r"|\bcurl\b[^\n]{0,300}?-X\s*(POST|PUT)|\bwget\b[^\n]{0,300}?--post-(data|file)"
    r"|(Invoke-RestMethod|Invoke-WebRequest|\biwr\b|\birm\b)[^\n]{0,300}?-Method\s+(Post|Put)"
    r"|\.Upload(String|File|Data|Values)(Async)?\(|method\s*:\s*[\"'](POST|PUT)|\baxios\.(post|put)\("
    r"|\brequests\.(post|put)\(|\bhttp\.Post(Form)?\(|\.(Post|Put)Async\(|CURLOPT_(POSTFIELDS|UPLOAD)\b"
    r"|\bsendBeacon\(|\bNet::HTTP\.post|\bhttp\.request\(|\.post\(\s*[\"']https?:|\bscp\s[^\n]{0,200}\s\S{1,80}@\S{1,80}:"
    r"|\bnc\s+(-\w+\s+)*[\w.\-]{4,80}\s+\d{2,5}\s*<|\|\s*nc\s+[\w.\-]{4,80}\s+\d{2,5}|\bsendto?\s*\(\s*\w*sock)")

DOWNLOAD = _c(
    r"(\bcurl\s[^\n]{0,300}?https?://|\bwget\s[^\n]{0,300}?https?://|\bInvoke-WebRequest\b|\biwr\s|\bInvoke-RestMethod\b|\birm\s"
    r"|DownloadString|DownloadFile|DownloadData|\bfetch\(\s*[\"'`]https?:|\baxios\.get\(|\bhttps?\.get\(|\bhttp\.Get\("
    r"|reqwest::(blocking::)?get|certutil[^\n]{0,100}-urlcache|bitsadmin[^\n]{0,100}/transfer|Start-BitsTransfer"
    r"|file_get_contents\(\s*[\"']https?:|\burlopen\(|\brequests\.get\()")

EXEC = _c(
    r"(\beval\b|\bexec(Sync|File|FileSync)?\s*\(|\bsystem\s*\(|\bpopen\s*\(|child_process|\bspawn(Sync)?\s*\("
    r"|getRuntime\(\)\.exec|\bProcessBuilder\b|Process\.Start\b|Command::new|exec\.Command|\bshell_exec\b|\bpassthru\b"
    r"|\bproc_open\b|\bInvoke-Expression\b|\biex\b|\bStart-Process\b|\bloadstring\b|os\.execute|new\s+Function\s*\("
    r"|Assembly\.Load|\|\s*(sudo\s+)?(ba|z|da)?sh\b|(^|[;&|]\s*)(ba|z)?sh\s+[\"']?\$)")

DECODE = _c(r"(\batob\s*\(|Buffer\.from\([^\n]{0,200}[\"'](base64|hex)[\"']|base64\s+(-d|--decode|-D)\b|FromBase64String"
            r"|\bbase64_decode\b|Base64\.getDecoder|StdEncoding\.DecodeString|String\.fromCharCode|b64decode|xxd\s+-r)")

VERIFY = _c(r"(sha(256|512)sum[^\n]{0,80}(-c|--check)|shasum[^\n]{0,80}(-c|--check)|Get-FileHash|gpg[^\n]{0,80}--verify"
            r"|cosign\s+verify|minisign\s+-V|signify\s+-V|createHash\(|verifySignature|ADD\s+--checksum)")

# (rule, regex, tags). Applied to executable lines, command strings and decoded payloads.
LINE_RULES = [
    ("ES-EXEC-001", _c(r"\b(curl|wget)\b[^\n|]{0,300}\|\s*(sudo\s+(-\w+\s+)*)?((ba|z|da|k)?sh|python[23]?|perl|ruby|node)\b(?!\s+-[cm])"), ("download", "exec", "network")),
    ("ES-EXEC-001", _c(r"(\biex\b|Invoke-Expression)[^\n]{0,200}(DownloadString|\biwr\b|\birm\b|Invoke-WebRequest|Invoke-RestMethod)"), ("download", "exec", "network")),
    ("ES-EXEC-001", _c(r"(DownloadString|\biwr\s|\birm\s|Invoke-WebRequest|Invoke-RestMethod)[^\n]{0,300}\|\s*(iex\b|Invoke-Expression)"), ("download", "exec", "network")),
    ("ES-EXEC-001", _c(r"((ba|z)?sh\s+-c\s+[\"']?\$\(\s*(curl|wget)\b|(source|\beval)\s+[\"']?(<|\$)\(\s*(curl|wget)\b|(ba|z)?sh\s+<\(\s*(curl|wget)\b)"), ("download", "exec", "network")),
    ("ES-EXEC-001", _c(r"(\bmshta(\.exe)?\s+[\"']?https?:|regsvr32[^\n]{0,100}/i:https?:)"), ("download", "exec", "network")),
    ("ES-PERS-001", _c(r"(CurrentVersion\\{1,2}Run(Once)?\b|\bschtasks(\.exe)?\s+/create|Register-ScheduledTask|New-Service\b|\bsc(\.exe)?\s+create\s"
                       r"|Library/Launch(Agents|Daemons)|/etc/systemd/system/|\.config/systemd/user|systemctl\s+(--user\s+)?enable\b|/etc/cron|\bcrontab\s+(-\s|-$|[^-\s])"
                       r"|\|\s*crontab\b|/etc/rc\.local|/etc/init\.d/|>>?\s*[\"']?(~|\$HOME|\$\{HOME\})/\.(bashrc|zshrc|profile|bash_profile|zprofile)"
                       r"|Start Menu\\{1,2}Programs\\{1,2}Startup|\.config/autostart|__EventFilter|/etc/ld\.so\.preload)"), ("persistence",)),
    ("ES-EVADE-001", _c(r"(Set-MpPreference\s[^\n]{0,200}-Disable\w+\s+(\$true|1)|Add-MpPreference\s[^\n]{0,100}-Exclusion|netsh\s+(adv)?firewall[^\n]{0,80}(state\s+off|disable)"
                        r"|\bsetenforce\s+0|systemctl\s+(stop|disable|mask)\s+(apparmor|firewalld|ufw|auditd|clamav\S*)|\bufw\s+disable|DisableAntiSpyware|spctl\s+--master-disable|csrutil\s+disable|iptables\s+-F\b)"), ()),
    ("ES-EVADE-002", _c(r"(wevtutil(\.exe)?\s+(cl|clear-log)\b|Clear-EventLog|\bhistory\s+-c\b|unset\s+HISTFILE|HISTFILE=/dev/null|HISTSIZE=0\b"
                        r"|\b(rm|shred|truncate)\b[^\n]{0,80}(/var/log/|\.bash_history|\.zsh_history)|>\s*/var/log/(auth|syslog|wtmp|secure))"), ()),
    ("ES-EVADE-003", _c(r"(-W(indowStyle)?\s+Hidden\b|\bnohup\b[^\n]{0,300}>\s*/dev/null|CREATE_NO_WINDOW|SW_HIDE\b|windowsHide\s*:\s*true|\bsetsid\b[^\n]{0,200}>\s*/dev/null|\bdisown\b)"), ()),
    ("ES-EVADE-004", _c(r"(IsDebuggerPresent|CheckRemoteDebuggerPresent|PTRACE_TRACEME|\b(vboxservice|vmtoolsd|sbiedll|wireshark\.exe|procmon\.exe|x64dbg)\b)"), ()),
    ("ES-DEST-001", _c(r"(\brm\s+(-[a-z]*\s+)*-[a-z]*(rf|fr)[a-z]*\s+(--no-preserve-root\s+)?[\"']?(/|~|\$HOME|\$\{HOME\}|/\*|~/\*|/home|/etc|/usr)/?\*?[\"']?(\s|$|;|&)"
                       r"|--no-preserve-root|\bformat\s+[a-z]:\s*/[qy]|\bmkfs(\.\w+)?\s+/dev/|\bdd\s[^\n]{0,100}of=/dev/(sd|nvme|hd)|\b(rd|rmdir)\s+/s\s+/q\s+([a-z]:\\|%USERPROFILE%)\s*($|&)"
                       r"|\bdel\s+/[fsq](\s+/[fsq]){1,2}\s+([a-z]:\\\*|%USERPROFILE%)|Remove-Item[^\n]{0,100}(\$env:USERPROFILE|[A-Z]:\\)[\"']?\s[^\n]{0,60}-Recurse|\bcipher\s+/w:)"), ()),
    ("ES-DEST-002", _c(r"(vssadmin(\.exe)?\s+(delete\s+shadows|resize\s+shadowstorage)|wmic\s+shadowcopy\s+delete|wbadmin\s+delete\s+(catalog|systemstatebackup|backup)"
                       r"|bcdedit[^\n]{0,80}(recoveryenabled\s+no|ignoreallfailures)|Win32_ShadowCopy[^\n]{0,80}(Delete|Remove-WmiObject)|tmutil\s+delete)"), ()),
    ("ES-DEST-003", _c(r"(your (files|documents|data) (have been|are) encrypted|pay[^\n]{0,60}(bitcoin|monero)[^\n]{0,60}decrypt)"), ()),
    ("ES-SURV-001", _c(r"(GetAsyncKeyState|SetWindowsHookEx\w?\s*\(\s*(WH_KEYBOARD|13\b)|WH_KEYBOARD_LL|/dev/input/event|\biohook\b|node-global-key-listener)"), ()),
    ("ES-SURV-002", _c(r"(CopyFromScreen|BitBlt\s*\(|CGWindowListCreateImage|\bscreencapture\s+-|desktopCapturer|\bscrot\b|\bimport\s+-window\s+root)"), ()),
    ("ES-SURV-003", _c(r"(Get-Clipboard|Set-Clipboard|GetClipboardData|SetClipboardData|navigator\.clipboard\.readText|\bpbpaste\b|xclip\s[^\n]{0,60}-o\b)"), ()),
    ("ES-C2-001", _c(r"((ba|z)?sh\s+-i\s*>&?\s*/dev/(tcp|udp)/|\bnc(at)?\s+[^\n]{0,80}-e\s+/bin/(ba)?sh|mkfifo\s[^\n]{0,200}\|\s*(/bin/)?(ba)?sh\s+-i[^\n]{0,100}\|\s*nc\b"
                     r"|System\.Net\.Sockets\.TCPClient[^\n]{0,300}(iex|Invoke-Expression)|\bsocat\s[^\n]{0,100}exec:[\"']?(/bin/)?(ba)?sh)"), ("network", "exec")),
    ("ES-MINE-001", _c(r"(stratum\d?\+(tcp|ssl)://|\bxmrig\b|--donate-level|\bcryptonight\b|\bminerd\b|coinhive|--randomx)"), ("network",)),
    ("ES-EXFIL-001", _c(r"(discord(app)?\.com/api/webhooks/|hooks\.slack\.com/services/|api\.telegram\.org/bot|webhook\.site/|\brequestbin\b|pipedream\.net|transfer\.sh/|file\.io\b|pastebin\.com/api|oastify\.com|\.oast\.(fun|pro|site)|burpcollaborator)"), ("network",)),
    ("ES-OBF-004", _c(r"\b(powershell|pwsh)(\.exe)?\b[^\n]{0,200}\s-(e|ec|en|enc|enco|encod|encode|encodedc?o?m?m?a?n?d?)\s+[A-Za-z0-9+/=]{16,}"), ("decode", "exec")),
]

SECRETS = re.compile(r"(\bAKIA[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{36}\b|-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"
                     r"|\bxox[abprs]-[0-9A-Za-z\-]{20,})")
URL = re.compile(r"\b(?:https?|ftp|wss?|stratum\d?\+(?:tcp|ssl))://[^\s\"'<>`\\)\]}{|^]{3,300}", re.I)
