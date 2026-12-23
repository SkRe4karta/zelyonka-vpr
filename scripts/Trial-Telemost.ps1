#requires -Version 7.4
# Interactive operator console. ssh.exe reads the password directly from the console.
# No user input is interpolated into the remote command. Only the room and fixed
# mode names cross stdin, and only numeric/symbolic statuses come back.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$KnownHosts,
    [Parameter(Mandatory)][string]$Fingerprint,
    [Parameter(Mandatory)][string]$ControlDirectory
)
$ErrorActionPreference = 'Stop'
$KnownHosts = (Resolve-Path -LiteralPath $KnownHosts).Path
$ControlDirectory = (Resolve-Path -LiteralPath $ControlDirectory).Path
$lines = @(Get-Content -LiteralPath $KnownHosts)
if ($lines.Count -ne 1 -or $lines[0] -notmatch '^(\d+\.\d+\.\d+\.\d+) ssh-ed25519 '){
    throw 'Expected a single pinned IPv4 lab server.'
}
$address = [ipaddress]::Parse($Matches[1]).ToString()
$ssh = Join-Path $env:SystemRoot 'System32\OpenSSH\ssh.exe'
$pin = & (Join-Path $env:SystemRoot 'System32\OpenSSH\ssh-keygen.exe') -lf $KnownHosts
if ($LASTEXITCODE -or ($pin -split ' ')[1] -cne $Fingerprint){throw 'Wrong server identity.'}
$room = $env:ZV_TRIAL_ROOM
Remove-Item Env:\ZV_TRIAL_ROOM -ErrorAction SilentlyContinue
if ($room -cnotmatch '\A[0-9]{10,20}\z'){throw 'Expected a numeric Telemost room ID.'}
$status = Join-Path $ControlDirectory 'status.txt'
$modePath = Join-Path $ControlDirectory 'mode.txt'
$program = @'
import hashlib, json, os, re, secrets, select, subprocess, sys, tempfile, time
from pathlib import Path
os.umask(0o077)
def run(*args):
    return subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, timeout=20).returncode == 0
def regular(p):
    return not p.is_symlink() and p.is_file() and p.stat().st_uid == 0
def check(ok,code):
    if not ok:
        print(code,flush=True)
        sys.exit(1)
def live(unit):
    return run("systemctl","is-active","--quiet",unit+".service")
room = sys.stdin.readline().strip()
check(re.fullmatch(r"[0-9]{10,20}",room),"invalid_room")
base = Path("/etc/zelyonka-vpr")
check(not base.is_symlink() and base.stat().st_uid == 0 and base.stat().st_mode & 0o077 == 0,"base_permissions")
stock = "c1dc873b137e9a510dd5ff89d5ea88a7a49784ccb6aca102e5f1706740da4848"
matches = []
for p in base.iterdir():
    if not re.fullmatch("zv[0-9a-f]{13}",p.name) or p.is_symlink() or not p.is_dir():
        continue
    if p.stat().st_uid or p.stat().st_mode & 0o077 or not regular(p/"engine") or not regular(p/"config"):
        continue
    if hashlib.sha256((p/"engine").read_bytes()).hexdigest() != stock:
        continue
    c = json.loads((p/"config").read_bytes())
    if c["mode"] == "srv" and c["auth"]["provider"] == "telemost" and c["net"]["transport"] == "vp8channel" and "wire" not in c:
        matches.append((p,c))
check(len(matches)==1,"no_unique_stock_vp8")
folder,config = matches[0]
check(config["room"]["id"] != room,"already_configured")
check(live(folder.name),"original_offline")
check(not (folder/"transition").exists(),"pending_change")
print("pinned_stock_online",flush=True)
config["room"]["id"]=room
config.pop("stats",None)
config["debug"]=False
tag = "zv-rtc-test-"+secrets.token_hex(5)
started = False
def stop():
    global started
    if started:
        run("systemctl","stop",tag+".service")
        check(not live(tag),"stop_failed")
        started = False
with tempfile.TemporaryDirectory(prefix=tag+"-",dir="/run") as tmp:
    path = Path(tmp)/"config"
    deadline = time.monotonic()+1800
    try:
        while time.monotonic()<deadline:
            if not select.select([sys.stdin],[],[],5)[0]:
                if started and not live(tag):
                    print("trial_exited",flush=True)
                    started=False
                continue
            mode=sys.stdin.readline().strip()
            if mode not in ("vp8","paced","tile","qr"):
                break
            stop()
            c=json.loads(json.dumps(config))
            if mode == "paced":
                c["vp8"]=dict(fps=5,batch_size=1)
            elif mode != "vp8":
                c.pop("vp8",None)
                c["net"]["transport"]="videochannel"
                c["video"]=dict(width=1080 if mode=="tile" else 1920,height=1080,fps=30,codec="tile" if mode=="tile" else "qrcode",qr_size=0,qr_recovery="low",tile_module=4,tile_rs=20)
            path.write_text(json.dumps(c))
            root="/run/"+tag
            props=["DynamicUser=yes","PrivateTmp=yes","PrivateDevices=yes","NoNewPrivileges=yes",
                "ProtectSystem=strict","ProtectHome=yes","UMask=0077","RuntimeMaxSec=1800","TimeoutStopSec=10",
                "StandardOutput=null","StandardError=null","RuntimeDirectory="+tag,"LoadCredential=config:"+str(path),
                "BindReadOnlyPaths="+str(folder/"engine")+":"+root+"/engine"]
            check(run("systemd-run","--quiet","--collect","--unit="+tag,"--service-type=exec",
                "--expand-environment=no",*["--property="+x for x in props],
                "/bin/sh","-c","exec \"$RUNTIME_DIRECTORY/engine\" \"$CREDENTIALS_DIRECTORY/config\""),"start_failed")
            started=True
            time.sleep(3)
            check(live(tag),"trial_not_running")
            path.unlink()
            print(mode+"_active",flush=True)
    finally:
        stop()
        print("original_active" if live(folder.name) else "check_original",flush=True)
'@
if ($program.Contains("'")){throw 'Unexpected quote in trial script.'}
$psi = [Diagnostics.ProcessStartInfo]::new($ssh)
$psi.UseShellExecute = $false
$psi.RedirectStandardInput = $true
$psi.RedirectStandardOutput = $true
$psi.StandardInputEncoding = [Text.UTF8Encoding]::new($false)
foreach ($a in @('-T','-F','none','-o','StrictHostKeyChecking=yes','-o','HostKeyAlgorithms=ssh-ed25519',
    '-o',"UserKnownHostsFile=$KnownHosts",'-o','GlobalKnownHostsFile=none','-o','ForwardAgent=no',
    '-o','ClearAllForwardings=yes','-o','PreferredAuthentications=password','-o','PubkeyAuthentication=no',
    '-o','NumberOfPasswordPrompts=2','-o','ConnectTimeout=12','-o','ServerAliveInterval=10',
    '-o','ServerAliveCountMax=3',"root@$address","python3 -I -u -c '$($program.ReplaceLineEndings([string][char]10))'")){
    $psi.ArgumentList.Add($a)
}
function Write-TrialStatus([string]$Message){
    if ($Message -cnotmatch '^[a-z0-9_]{1,48}$'){return}
    Add-Content -LiteralPath $status -Value $Message -Encoding ascii
    Write-Host $Message
}
$Host.UI.RawUI.WindowTitle='zelenoglasska | OpenSSH | olcRTC'
Write-Host "Тест обычного olcRTC на VPS  root@$address"
Write-Host "Проверенный ключ SSH  $Fingerprint"
Write-Host 'Введите пароль VPS в запросе OpenSSH. При вводе символы не видны.'
Write-Host 'Оставьте окно открытым до завершения теста. Максимум 30 минут после входа.'
Write-TrialStatus 'waiting_for_ssh'
$p = [Diagnostics.Process]::Start($psi)
try {
    $p.StandardInput.WriteLine($room)
    $next = $p.StandardOutput.ReadLineAsync()
    $allowed = $false
    $last = ''
    while ($true) {
        if ($next.Wait(500)){
            $line = $next.Result
            if ($null -eq $line){break}
            Write-TrialStatus $line
            if ($line -ceq 'pinned_stock_online'){$allowed=$true}
            $next = $p.StandardOutput.ReadLineAsync()
        }
        if (!$allowed -or $p.HasExited){continue}
        $mode = (Get-Content -LiteralPath $modePath -Raw).Trim()
        if ($mode -cnotin @('vp8','paced','tile','qr','stop')){throw 'Invalid mode'}
        if ($mode -cne $last){
            $p.StandardInput.WriteLine($mode)
            $last=$mode
            if ($mode -ceq 'stop'){$allowed=$false}
        }
    }
    $p.WaitForExit()
    Write-TrialStatus ('ssh_exit_'+$p.ExitCode)
} finally {
    $p.StandardInput.Close()
    $p.Dispose()
}
Start-Sleep -Seconds 6
