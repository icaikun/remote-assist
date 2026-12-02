"""Client script templates for Windows (PowerShell + Native Mini Monitor GUI) and macOS/Linux (Bash).

Features:
- Zero external dependencies on client machines
- Full application-layer End-to-End Encryption (AES-256-CBC + HMAC-SHA256, Encrypt-then-MAC)
- Session encryption key K is passed in the user's terminal command and NEVER sent over HTTP
- Windows Native WinForms Mini Monitor Window (real-time activity status, scrollable audit log,
  live-toggleable Confirm Mode, Always-on-Top toggle, instant Red Disconnect button)
- Instant Ctrl+C / close-window cleanup with zero persistence
"""

from __future__ import annotations


def _clean_brand(brand: str) -> str:
    cleaned = "".join(ch for ch in (brand or "").strip() if ch not in "`\"'$\\\r\n")
    return cleaned or "Remote Assist"


def render_windows_ps1(base_url: str, token: str, confirm: bool = False, gui: bool = True, brand: str = "Remote Assist") -> str:
    confirm_val = "$true" if confirm else "$false"
    gui_val = "$true" if gui else "$false"
    brand_safe = _clean_brand(brand)
    script = r'''$ErrorActionPreference = "Continue"
try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType](3072 -bor 12288) } catch { [Net.ServicePointManager]::SecurityProtocol = 3072 }
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8

$BaseUrl = "__BASE_URL__"
$Token = "__TOKEN__"
$ConfirmMode = __CONFIRM_VAL__
$EnableGui = __GUI_VAL__

if ([string]::IsNullOrWhiteSpace($k)) {
    $k = Read-Host "请输入端到端加密密钥 (k)"
}
$SessionKey = $k.Trim()

$WorkerCode = {
    param($Shared, $BaseUrl, $Token, $SessionKey)

    $ErrorActionPreference = "Continue"
    try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType](3072 -bor 12288) } catch { [Net.ServicePointManager]::SecurityProtocol = 3072 }
    [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
    $OutputEncoding = [System.Text.Encoding]::UTF8

    $sha256 = [System.Security.Cryptography.SHA256]::Create()
    $EncKey = $sha256.ComputeHash([System.Text.Encoding]::ASCII.GetBytes("${SessionKey}:enc"))
    $MacHashBytes = $sha256.ComputeHash([System.Text.Encoding]::ASCII.GetBytes("${SessionKey}:mac"))
    $MacHex = -join ($MacHashBytes | ForEach-Object { $_.ToString("x2") })
    $MacKey = [System.Text.Encoding]::ASCII.GetBytes($MacHex)

    function Add-Log([string]$Msg) {
        $line = "[$(Get-Date -Format 'HH:mm:ss')] $Msg"
        $Shared.Logs.Enqueue($line)
    }

    function Set-Status([string]$Text, [string]$Kind = "Info") {
        $Shared.StatusText = $Text
        $Shared.StatusKind = $Kind
    }

    function To-B64([string]$s) {
        if ($null -eq $s) { $s = "" }
        return [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($s))
    }

    function From-B64([string]$s) {
        if ([string]::IsNullOrWhiteSpace($s)) { return "" }
        return [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($s.Trim()))
    }

    function Protect-Blob([byte[]]$Plain) {
        if ($null -eq $Plain) { $Plain = [byte[]]@() }
        $iv = New-Object byte[] 16
        $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
        $rng.GetBytes($iv)
        $rng.Dispose()

        $aes = [System.Security.Cryptography.Aes]::Create()
        $aes.KeySize = 256
        $aes.Mode = [System.Security.Cryptography.CipherMode]::CBC
        $aes.Padding = [System.Security.Cryptography.PaddingMode]::PKCS7
        $aes.Key = $EncKey
        $aes.IV = $iv

        $ms = New-Object System.IO.MemoryStream
        $enc = $aes.CreateEncryptor()
        $cs = New-Object System.Security.Cryptography.CryptoStream($ms, $enc, [System.Security.Cryptography.CryptoStreamMode]::Write)
        $cs.Write($Plain, 0, $Plain.Length)
        $cs.FlushFinalBlock()
        $ct = $ms.ToArray()
        $cs.Dispose(); $ms.Dispose(); $enc.Dispose(); $aes.Dispose()

        $ivCt = New-Object byte[] ($iv.Length + $ct.Length)
        [Array]::Copy($iv, 0, $ivCt, 0, $iv.Length)
        [Array]::Copy($ct, 0, $ivCt, $iv.Length, $ct.Length)

        $hmac = New-Object System.Security.Cryptography.HMACSHA256(,$MacKey)
        $tag = $hmac.ComputeHash($ivCt)
        $hmac.Dispose()

        $out = New-Object byte[] ($ivCt.Length + $tag.Length)
        [Array]::Copy($ivCt, 0, $out, 0, $ivCt.Length)
        [Array]::Copy($tag, 0, $out, $ivCt.Length, $tag.Length)
        return $out
    }

    function Unprotect-Blob([byte[]]$Blob) {
        if ($null -eq $Blob -or $Blob.Length -lt 64 -or (($Blob.Length - 48) % 16) -ne 0) {
            throw "Invalid encrypted payload length"
        }
        $ivCtLen = $Blob.Length - 32
        $ivCt = New-Object byte[] $ivCtLen
        $tag = New-Object byte[] 32
        [Array]::Copy($Blob, 0, $ivCt, 0, $ivCtLen)
        [Array]::Copy($Blob, $ivCtLen, $tag, 0, 32)

        $hmac = New-Object System.Security.Cryptography.HMACSHA256(,$MacKey)
        $expected = $hmac.ComputeHash($ivCt)
        $hmac.Dispose()

        $diff = 0
        for ($i = 0; $i -lt 32; $i++) {
            $diff = $diff -bor ($tag[$i] -bxor $expected[$i])
        }
        if ($diff -ne 0) {
            throw "HMAC verification failed (key mismatch or tampered data)"
        }

        $iv = New-Object byte[] 16
        $ctLen = $ivCtLen - 16
        $ct = New-Object byte[] $ctLen
        [Array]::Copy($ivCt, 0, $iv, 0, 16)
        [Array]::Copy($ivCt, 16, $ct, 0, $ctLen)

        $aes = [System.Security.Cryptography.Aes]::Create()
        $aes.KeySize = 256
        $aes.Mode = [System.Security.Cryptography.CipherMode]::CBC
        $aes.Padding = [System.Security.Cryptography.PaddingMode]::PKCS7
        $aes.Key = $EncKey
        $aes.IV = $iv

        $msIn = New-Object System.IO.MemoryStream(,$ct)
        $dec = $aes.CreateDecryptor()
        $cs = New-Object System.Security.Cryptography.CryptoStream($msIn, $dec, [System.Security.Cryptography.CryptoStreamMode]::Read)
        $msOut = New-Object System.IO.MemoryStream
        $cs.CopyTo($msOut)
        $plain = $msOut.ToArray()
        $cs.Dispose(); $msOut.Dispose(); $msIn.Dispose(); $dec.Dispose(); $aes.Dispose()
        return $plain
    }

    function Pack-Envelope([hashtable]$Hdrs, [byte[]]$Body) {
        $lines = New-Object System.Collections.Generic.List[string]
        foreach ($hk in $Hdrs.Keys) {
            $v = [string]$Hdrs[$hk]
            $v = $v.Replace("`r", "").Replace("`n", " ")
            $lines.Add("${hk}: ${v}")
        }
        $headBytes = [System.Text.Encoding]::UTF8.GetBytes(($lines -join "`n") + "`n`n")
        if ($null -eq $Body -or $Body.Length -eq 0) { return $headBytes }
        $out = New-Object byte[] ($headBytes.Length + $Body.Length)
        [Array]::Copy($headBytes, 0, $out, 0, $headBytes.Length)
        [Array]::Copy($Body, 0, $out, $headBytes.Length, $Body.Length)
        return $out
    }

    function Unpack-Envelope([byte[]]$Raw) {
        $sep = -1
        for ($i = 0; $i -lt ($Raw.Length - 1); $i++) {
            if ($Raw[$i] -eq 10 -and $Raw[$i + 1] -eq 10) {
                $sep = $i
                break
            }
        }
        if ($sep -lt 0) { throw "Malformed envelope" }
        $headText = [System.Text.Encoding]::UTF8.GetString($Raw, 0, $sep)
        $hdrs = @{}
        foreach ($line in ($headText -split "`n")) {
            $idx = $line.IndexOf(":")
            if ($idx -gt 0) {
                $hk = $line.Substring(0, $idx).Trim().ToLowerInvariant()
                $hv = $line.Substring($idx + 1).Trim()
                $hdrs[$hk] = $hv
            }
        }
        $bodyLen = $Raw.Length - ($sep + 2)
        $body = New-Object byte[] $bodyLen
        if ($bodyLen -gt 0) {
            [Array]::Copy($Raw, $sep + 2, $body, 0, $bodyLen)
        }
        return @{ Headers = $hdrs; Body = $body }
    }

    function Invoke-RawHttp {
        param(
            [string]$Method,
            [string]$Url,
            [hashtable]$Headers = @{},
            [byte[]]$BodyBytes = $null,
            [int]$TimeoutSec = 30
        )
        $req = [System.Net.HttpWebRequest]::Create($Url)
        $req.Method = $Method
        $req.Timeout = $TimeoutSec * 1000
        $req.ReadWriteTimeout = $TimeoutSec * 1000
        $req.AllowAutoRedirect = $true
        $req.UserAgent = "RemoteAssist-Win/2.1"
        foreach ($hk in $Headers.Keys) {
            $req.Headers[$hk] = [string]$Headers[$hk]
        }
        $Shared.ActiveReq = $req
        try {
            if ($null -ne $BodyBytes) {
                $req.ContentLength = $BodyBytes.Length
                $req.ContentType = "application/octet-stream"
                $stream = $req.GetRequestStream()
                $stream.Write($BodyBytes, 0, $BodyBytes.Length)
                $stream.Close()
            } elseif ($Method -eq "POST") {
                $req.ContentLength = 0
            }

            try {
                $resp = $req.GetResponse()
            } catch [System.Net.WebException] {
                if ($_.Exception.Response) {
                    $resp = $_.Exception.Response
                } else {
                    throw
                }
            }

            $status = [int]$resp.StatusCode
            $respHeaders = @{}
            foreach ($hk in $resp.Headers.AllKeys) {
                $respHeaders[$hk.ToLowerInvariant()] = $resp.Headers[$hk]
            }
            $ms = New-Object System.IO.MemoryStream
            $rs = $resp.GetResponseStream()
            if ($rs) {
                $rs.CopyTo($ms)
                $rs.Close()
            }
            $resp.Close()
            return @{
                Status  = $status
                Headers = $respHeaders
                Bytes   = $ms.ToArray()
            }
        } finally {
            $Shared.ActiveReq = $null
        }
    }

    function Run-CmdWithTimeout {
        param(
            [string]$CommandText,
            [string]$WorkDir,
            [int]$TimeoutSec = 60
        )
        $preamble = "`$ProgressPreference='SilentlyContinue'; [Console]::OutputEncoding=[System.Text.Encoding]::UTF8; `$OutputEncoding=[System.Text.Encoding]::UTF8; "
        $fullCmd = $preamble + $CommandText
        $enc = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($fullCmd))

        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = "powershell.exe"
        $psi.Arguments = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand $enc"
        if ($WorkDir -and (Test-Path $WorkDir)) {
            $psi.WorkingDirectory = $WorkDir
        } else {
            $psi.WorkingDirectory = (Get-Location).Path
        }
        $psi.UseShellExecute = $false
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
        $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8
        $psi.StandardErrorEncoding = [System.Text.Encoding]::UTF8
        $psi.CreateNoWindow = $true

        $proc = New-Object System.Diagnostics.Process
        $proc.StartInfo = $psi
        $null = $proc.Start()
        $outTask = $proc.StandardOutput.ReadToEndAsync()
        $errTask = $proc.StandardError.ReadToEndAsync()

        $elapsedMs = 0
        $limitMs = $TimeoutSec * 1000
        while (-not $proc.HasExited) {
            if ($Shared.Stop) {
                try { $proc.Kill() } catch {}
                return @{ ExitCode = 130; Output = "[ABORTED by user]" }
            }
            if ($elapsedMs -ge $limitMs) {
                try { $proc.Kill() } catch {}
                $outText = ""
                try { $outText = $outTask.Result } catch {}
                return @{ ExitCode = 124; Output = ($outText + "`n[TIMEOUT after ${TimeoutSec}s]") }
            }
            Start-Sleep -Milliseconds 150
            $elapsedMs += 150
        }

        $stdout = $outTask.Result
        $stderr = $errTask.Result
        $combined = $stdout
        if ($stderr) {
            if ($combined -and -not $combined.EndsWith("`n")) { $combined += "`n" }
            $combined += "[STDERR]`n" + $stderr
        }
        return @{ ExitCode = $proc.ExitCode; Output = $combined }
    }

    function Capture-ScreenPng {
        Add-Type -AssemblyName System.Windows.Forms
        Add-Type -AssemblyName System.Drawing
        $bounds = [System.Windows.Forms.SystemInformation]::VirtualScreen
        if ($bounds.Width -le 0 -or $bounds.Height -le 0) {
            $bounds = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
        }
        $bmp = New-Object System.Drawing.Bitmap($bounds.Width, $bounds.Height)
        $g = [System.Drawing.Graphics]::FromImage($bmp)
        $g.CopyFromScreen($bounds.Location, [System.Drawing.Point]::Empty, $bounds.Size)
        $ms = New-Object System.IO.MemoryStream
        $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
        $g.Dispose()
        $bmp.Dispose()
        return $ms.ToArray()
    }

    function Ask-Approve([string]$Desc) {
        if (-not $Shared.ConfirmMode) { return $true }
        if ($Shared.HasGui) {
            $Shared.AskEvent.Reset()
            $Shared.AskResult = $false
            $Shared.PendingAsk = $Desc
            $waited = 0
            while ($waited -lt 120000 -and (-not $Shared.Stop)) {
                if ($Shared.AskEvent.Wait(200)) { break }
                $waited += 200
            }
            $Shared.PendingAsk = $null
            if ($Shared.Stop) { return $false }
            return [bool]$Shared.AskResult
        } else {
            Write-Host ">>> 是否允许执行: $Desc ? [Y/n] " -ForegroundColor Yellow -NoNewline
            $ans = Read-Host
            return ([string]::IsNullOrWhiteSpace($ans) -or $ans -match "^[Yy]")
        }
    }

    function Preview-Text([string]$s, [int]$maxLen = 140) {
        if ([string]::IsNullOrEmpty($s)) { return "" }
        $one = ($s -replace "[\r\n]+", " ").Trim()
        if ($one.Length -gt $maxLen) { return $one.Substring(0, $maxLen) + "..." }
        return $one
    }

    try {
        Set-Status "正在建立 AES-256 端到端加密连接..." "Info"
        Add-Log "正在连接远程协助服务端..."

        $regPlain = Pack-Envelope @{
            "os"       = "windows"
            "host_b64" = (To-B64 $env:COMPUTERNAME)
            "user_b64" = (To-B64 $env:USERNAME)
            "cwd_b64"  = (To-B64 (Get-Location).Path)
            "arch"     = "$env:PROCESSOR_ARCHITECTURE"
        } ([byte[]]@())
        $regEnc = Protect-Blob $regPlain

        $reg = Invoke-RawHttp -Method "POST" -Url "$BaseUrl/api/register" -Headers @{"X-Assist-Token" = $Token} -BodyBytes $regEnc -TimeoutSec 20
        if ($reg.Status -ne 200) {
            Set-Status "认证或密钥校验失败 (HTTP $($reg.Status))" "Error"
            Add-Log "[错误] 连接或密钥校验失败 (HTTP $($reg.Status))，请确认链接是否已过期。"
            $Shared.WorkerDone = $true
            return
        }

        $regResp = Unpack-Envelope (Unprotect-Blob $reg.Bytes)
        $ClientId = $regResp.Headers["client_id"]
        $Shared.ClientId = $ClientId
        Set-Status "已连接 (会话 $ClientId) · 待命中，等待__BRAND__指令" "Ok"
        Add-Log "已建立端到端加密会话! 客户端 ID: $ClientId"
        Add-Log "提示: 本窗口会实时显示__BRAND__的每一步操作，随时可勾选确认模式或点击右下角立即断开。"

        $failCount = 0
        while (-not $Shared.Stop) {
            try {
                $poll = Invoke-RawHttp -Method "GET" -Url "$BaseUrl/api/poll?client_id=$ClientId" -Headers @{"X-Assist-Token" = $Token} -TimeoutSec 35
                $failCount = 0

                if ($poll.Status -eq 204) { continue }
                if ($poll.Status -eq 401 -or $poll.Status -eq 403 -or $poll.Status -eq 404) {
                    Set-Status "服务端会话已结束" "Warn"
                    Add-Log "服务端会话已结束 (HTTP $($poll.Status))，通道已安全关闭。"
                    $Shared.AutoClose = $true
                    break
                }
                if ($poll.Status -ne 200) {
                    Start-Sleep -Seconds 2
                    continue
                }

                $env = Unpack-Envelope (Unprotect-Blob $poll.Bytes)
                $th = $env.Headers
                $payload = $env.Body

                $taskId   = $th["task_id"]
                $taskType = $th["type"]
                $pathB64  = $th["path_b64"]
                $cwdB64   = $th["cwd_b64"]
                $descB64  = $th["desc_b64"]
                $descText = From-B64 $descB64
                $timeoutS = 60
                if ($th["timeout"]) {
                    [int]::TryParse($th["timeout"], [ref]$timeoutS) | Out-Null
                }

                $exitCode = 0
                $kind = "text"
                $respBytes = [byte[]]@()

                if ($taskType -eq "disconnect") {
                    Set-Status "__BRAND__已主动结束协助，即将自动退出" "Ok"
                    Add-Log "[断开] __BRAND__已主动结束本次协助，感谢使用！"
                    $resEnc = Protect-Blob (Pack-Envelope @{"exit_code"="0"; "kind"="text"} ([System.Text.Encoding]::UTF8.GetBytes("BYE")))
                    try {
                        Invoke-RawHttp -Method "POST" -Url "$BaseUrl/api/result?client_id=$ClientId&task_id=$taskId" -Headers @{"X-Assist-Token" = $Token} -BodyBytes $resEnc -TimeoutSec 10 | Out-Null
                    } catch {}
                    $Shared.AutoClose = $true
                    break
                }
                elseif ($taskType -eq "ping") {
                    $respBytes = [System.Text.Encoding]::UTF8.GetBytes("PONG")
                }
                elseif ($taskType -eq "exec") {
                    $cmdText = [System.Text.Encoding]::UTF8.GetString($payload)
                    $workDir = From-B64 $cwdB64
                    $label = if ($descText) { $descText } else { Preview-Text $cmdText 80 }
                    Set-Status "正在执行: $label" "Busy"
                    if ($descText) {
                        Add-Log "[执行] $descText"
                        Add-Log "       命令: $(Preview-Text $cmdText 160)"
                    } else {
                        Add-Log "[执行] $(Preview-Text $cmdText 160)"
                    }
                    $askMsg = if ($descText) { "操作说明: $descText`n`n命令内容:`n$(Preview-Text $cmdText 300)" } else { "命令内容:`n$(Preview-Text $cmdText 300)" }
                    if (-not (Ask-Approve $askMsg)) {
                        $exitCode = 126; $kind = "error"
                        $respBytes = [System.Text.Encoding]::UTF8.GetBytes("User declined execution.")
                        Add-Log "[已拒绝] 您已拒绝本次命令执行"
                    } else {
                        $res = Run-CmdWithTimeout -CommandText $cmdText -WorkDir $workDir -TimeoutSec $timeoutS
                        $exitCode = $res.ExitCode
                        $respBytes = [System.Text.Encoding]::UTF8.GetBytes($res.Output)
                        Add-Log "[完成] 退出码=$exitCode (返回 $($respBytes.Length) 字节)"
                    }
                }
                elseif ($taskType -eq "read") {
                    $targetPath = From-B64 $pathB64
                    $label = if ($descText) { $descText } else { $targetPath }
                    Set-Status "正在读取文件: $label" "Busy"
                    Add-Log "[读取文件] $targetPath"
                    if (-not (Ask-Approve "读取文件:`n$targetPath")) {
                        $exitCode = 126; $kind = "error"
                        $respBytes = [System.Text.Encoding]::UTF8.GetBytes("User declined file read.")
                        Add-Log "[已拒绝] 您已拒绝读取该文件"
                    } else {
                        try {
                            $respBytes = [System.IO.File]::ReadAllBytes($targetPath)
                            $kind = "binary"
                            Add-Log "[完成] 已读取 $($respBytes.Length) 字节"
                        } catch {
                            $exitCode = 1; $kind = "error"
                            $respBytes = [System.Text.Encoding]::UTF8.GetBytes($_.Exception.Message)
                            Add-Log "[失败] $($_.Exception.Message)"
                        }
                    }
                }
                elseif ($taskType -eq "write") {
                    $targetPath = From-B64 $pathB64
                    $label = if ($descText) { $descText } else { $targetPath }
                    Set-Status "正在写入文件: $label" "Busy"
                    Add-Log "[写入文件] $targetPath ($($payload.Length) 字节)"
                    if (-not (Ask-Approve "写入文件 ($($payload.Length) 字节):`n$targetPath")) {
                        $exitCode = 126; $kind = "error"
                        $respBytes = [System.Text.Encoding]::UTF8.GetBytes("User declined file write.")
                        Add-Log "[已拒绝] 您已拒绝写入该文件"
                    } else {
                        try {
                            $parent = Split-Path -Parent $targetPath
                            if ($parent -and -not (Test-Path $parent)) {
                                New-Item -ItemType Directory -Path $parent -Force | Out-Null
                            }
                            [System.IO.File]::WriteAllBytes($targetPath, $payload)
                            $respBytes = [System.Text.Encoding]::UTF8.GetBytes("WROTE $($payload.Length) bytes to $targetPath")
                            Add-Log "[完成] 已写入 $($payload.Length) 字节"
                        } catch {
                            $exitCode = 1; $kind = "error"
                            $respBytes = [System.Text.Encoding]::UTF8.GetBytes($_.Exception.Message)
                            Add-Log "[失败] $($_.Exception.Message)"
                        }
                    }
                }
                elseif ($taskType -eq "screenshot") {
                    Set-Status "正在截取当前屏幕..." "Busy"
                    Add-Log "[截屏] __BRAND__请求截取当前屏幕画面"
                    if (-not (Ask-Approve "截取您当前的屏幕画面")) {
                        $exitCode = 126; $kind = "error"
                        $respBytes = [System.Text.Encoding]::UTF8.GetBytes("User declined screenshot.")
                        Add-Log "[已拒绝] 您已拒绝截屏"
                    } else {
                        try {
                            $respBytes = Capture-ScreenPng
                            $kind = "binary"
                            Add-Log "[完成] 已发送截图 ($($respBytes.Length) 字节)"
                        } catch {
                            $exitCode = 1; $kind = "error"
                            $respBytes = [System.Text.Encoding]::UTF8.GetBytes($_.Exception.Message)
                            Add-Log "[失败] $($_.Exception.Message)"
                        }
                    }
                }
                else {
                    $exitCode = 1; $kind = "error"
                    $respBytes = [System.Text.Encoding]::UTF8.GetBytes("Unknown task type: $taskType")
                }

                if (-not $Shared.Stop) {
                    $resEnc = Protect-Blob (Pack-Envelope @{"exit_code"="$exitCode"; "kind"="$kind"} $respBytes)
                    Invoke-RawHttp -Method "POST" -Url "$BaseUrl/api/result?client_id=$ClientId&task_id=$taskId" -Headers @{"X-Assist-Token" = $Token} -BodyBytes $resEnc -TimeoutSec 60 | Out-Null
                    Set-Status "已连接 (会话 $ClientId) · 待命中，等待__BRAND__指令" "Ok"
                }
            } catch {
                if ($Shared.Stop) { break }
                $failCount++
                if ($failCount -ge 15) {
                    Set-Status "连续失联超过 15 次，已自动断开" "Error"
                    Add-Log "[断开] 连续失联超过 15 次，自动退出。"
                    break
                }
                Set-Status "网络波动，正在重连 ($failCount/15)..." "Warn"
                Add-Log "[重连] ($failCount/15) $($_.Exception.Message)"
                Start-Sleep -Seconds 2
            }
        }
    } catch {
        if (-not $Shared.Stop) {
            Set-Status "连接失败: $($_.Exception.Message)" "Error"
            Add-Log "[错误] $($_.Exception.Message)"
        }
    } finally {
        $Shared.WorkerDone = $true
    }
}

$CanGui = $EnableGui -and [Environment]::UserInteractive -and ([System.Threading.Thread]::CurrentThread.ApartmentState -eq 'STA')

$Shared = [hashtable]::Synchronized(@{
    Stop        = $false
    HasGui      = $CanGui
    ConfirmMode = $ConfirmMode
    ActiveReq   = $null
    StatusText  = "正在启动远程协助..."
    StatusKind  = "Info"
    ClientId    = ""
    WorkerDone  = $false
    AutoClose   = $false
    Logs        = [System.Collections.Concurrent.ConcurrentQueue[string]]::new()
    PendingAsk  = $null
    AskResult   = $false
    AskEvent    = [System.Threading.ManualResetEventSlim]::new($false)
})

if ($CanGui) {
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    [System.Windows.Forms.Application]::EnableVisualStyles()

    $rs = [runspacefactory]::CreateRunspace()
    $rs.ApartmentState = "MTA"
    $rs.Open()
    $ps = [powershell]::Create()
    $ps.Runspace = $rs
    $null = $ps.AddScript($WorkerCode).AddArgument($Shared).AddArgument($BaseUrl).AddArgument($Token).AddArgument($SessionKey)
    $asyncHandle = $ps.BeginInvoke()

    $form = New-Object System.Windows.Forms.Form
    $form.Text = "__BRAND__远程技术协助监控窗 (端到端加密)"
    $form.Size = New-Object System.Drawing.Size(580, 420)
    $form.MinimumSize = New-Object System.Drawing.Size(480, 320)
    $form.StartPosition = "Manual"
    $wa = [System.Windows.Forms.Screen]::PrimaryScreen.WorkingArea
    $form.Location = New-Object System.Drawing.Point(($wa.Right - 600), ($wa.Bottom - 440))
    $form.TopMost = $true
    $form.BackColor = [System.Drawing.Color]::FromArgb(248, 250, 252)
    $form.Font = New-Object System.Drawing.Font("Microsoft YaHei UI", 9)

    $header = New-Object System.Windows.Forms.Panel
    $header.Dock = "Top"
    $header.Height = 56
    $header.BackColor = [System.Drawing.Color]::FromArgb(15, 23, 42)
    $header.Padding = New-Object System.Windows.Forms.Padding(14, 8, 14, 6)

    $lblTitle = New-Object System.Windows.Forms.Label
    $lblTitle.Text = "__BRAND__远程技术协助 · 实时透明监控"
    $lblTitle.ForeColor = [System.Drawing.Color]::White
    $lblTitle.Font = New-Object System.Drawing.Font("Microsoft YaHei UI", 11, [System.Drawing.FontStyle]::Bold)
    $lblTitle.AutoSize = $true
    $lblTitle.Location = New-Object System.Drawing.Point(14, 8)
    $header.Controls.Add($lblTitle)

    $lblSub = New-Object System.Windows.Forms.Label
    $lblSub.Text = "AES-256 端到端加密  |  每步操作实时可见  |  关闭本窗口即彻底断开，零残留"
    $lblSub.ForeColor = [System.Drawing.Color]::FromArgb(148, 163, 184)
    $lblSub.Font = New-Object System.Drawing.Font("Microsoft YaHei UI", 8.5)
    $lblSub.AutoSize = $true
    $lblSub.Location = New-Object System.Drawing.Point(14, 32)
    $header.Controls.Add($lblSub)

    $statusPanel = New-Object System.Windows.Forms.Panel
    $statusPanel.Dock = "Top"
    $statusPanel.Height = 36
    $statusPanel.BackColor = [System.Drawing.Color]::FromArgb(238, 242, 255)

    $lblStatus = New-Object System.Windows.Forms.Label
    $lblStatus.Text = "正在建立加密连接..."
    $lblStatus.ForeColor = [System.Drawing.Color]::FromArgb(30, 58, 138)
    $lblStatus.Font = New-Object System.Drawing.Font("Microsoft YaHei UI", 9.5, [System.Drawing.FontStyle]::Bold)
    $lblStatus.Dock = "Fill"
    $lblStatus.TextAlign = "MiddleLeft"
    $lblStatus.Padding = New-Object System.Windows.Forms.Padding(14, 0, 14, 0)
    $statusPanel.Controls.Add($lblStatus)

    $footer = New-Object System.Windows.Forms.Panel
    $footer.Dock = "Bottom"
    $footer.Height = 52
    $footer.BackColor = [System.Drawing.Color]::FromArgb(241, 245, 249)

    $chkConfirm = New-Object System.Windows.Forms.CheckBox
    $chkConfirm.Text = "每步执行前弹窗询问我"
    $chkConfirm.Checked = $ConfirmMode
    $chkConfirm.AutoSize = $true
    $chkConfirm.Location = New-Object System.Drawing.Point(14, 16)
    $chkConfirm.Add_CheckedChanged({
        $Shared.ConfirmMode = $chkConfirm.Checked
        $stateStr = if ($chkConfirm.Checked) { "已开启 (每步弹窗确认)" } else { "已关闭 (自动执行并实时显示日志)" }
        $Shared.Logs.Enqueue("[$(Get-Date -Format 'HH:mm:ss')] [设置] 逐条确认模式: $stateStr")
    })
    $footer.Controls.Add($chkConfirm)

    $chkTop = New-Object System.Windows.Forms.CheckBox
    $chkTop.Text = "窗口置顶"
    $chkTop.Checked = $true
    $chkTop.AutoSize = $true
    $chkTop.Location = New-Object System.Drawing.Point(205, 16)
    $chkTop.Add_CheckedChanged({ $form.TopMost = $chkTop.Checked })
    $footer.Controls.Add($chkTop)

    $btnStop = New-Object System.Windows.Forms.Button
    $btnStop.Text = "立即断开并退出"
    $btnStop.Size = New-Object System.Drawing.Size(136, 32)
    $btnStop.Anchor = [System.Windows.Forms.AnchorStyles]::Right -bor [System.Windows.Forms.AnchorStyles]::Top
    $btnStop.Location = New-Object System.Drawing.Point(($footer.Width - 150), 10)
    $btnStop.BackColor = [System.Drawing.Color]::FromArgb(220, 38, 38)
    $btnStop.ForeColor = [System.Drawing.Color]::White
    $btnStop.FlatStyle = "Flat"
    $btnStop.FlatAppearance.BorderSize = 0
    $btnStop.Font = New-Object System.Drawing.Font("Microsoft YaHei UI", 9, [System.Drawing.FontStyle]::Bold)
    $btnStop.Cursor = [System.Windows.Forms.Cursors]::Hand
    $btnStop.Add_Click({
        $Shared.Stop = $true
        $Shared.AskEvent.Set()
        try { if ($Shared.ActiveReq) { $Shared.ActiveReq.Abort() } } catch {}
        $form.Close()
    })
    $footer.Controls.Add($btnStop)

    $txtLog = New-Object System.Windows.Forms.TextBox
    $txtLog.Multiline = $true
    $txtLog.ReadOnly = $true
    $txtLog.ScrollBars = "Vertical"
    $txtLog.WordWrap = $true
    $txtLog.Dock = "Fill"
    $txtLog.BackColor = [System.Drawing.Color]::FromArgb(11, 18, 32)
    $txtLog.ForeColor = [System.Drawing.Color]::FromArgb(226, 232, 240)
    $txtLog.BorderStyle = "None"
    $txtLog.Font = New-Object System.Drawing.Font("Consolas", 9.5)

    $form.Controls.Add($txtLog)
    $form.Controls.Add($statusPanel)
    $form.Controls.Add($header)
    $form.Controls.Add($footer)

    $script:LastStatus = ""
    $script:LastKind = ""
    $script:ClosingTicks = 0
    $script:ShowingDialog = $false

    $timer = New-Object System.Windows.Forms.Timer
    $timer.Interval = 150
    $timer.Add_Tick({
        $item = $null
        $batch = New-Object System.Text.StringBuilder
        while ($Shared.Logs.TryDequeue([ref]$item)) {
            $null = $batch.AppendLine($item)
            Write-Host $item
        }
        if ($batch.Length -gt 0) {
            $txtLog.AppendText($batch.ToString())
            $txtLog.SelectionStart = $txtLog.TextLength
            $txtLog.ScrollToCaret()
        }

        if ($Shared.StatusText -ne $script:LastStatus -or $Shared.StatusKind -ne $script:LastKind) {
            $script:LastStatus = $Shared.StatusText
            $script:LastKind = $Shared.StatusKind
            $lblStatus.Text = $script:LastStatus
            switch ($script:LastKind) {
                "Ok"    { $statusPanel.BackColor = [System.Drawing.Color]::FromArgb(236, 253, 245); $lblStatus.ForeColor = [System.Drawing.Color]::FromArgb(6, 95, 70) }
                "Busy"  { $statusPanel.BackColor = [System.Drawing.Color]::FromArgb(254, 243, 199); $lblStatus.ForeColor = [System.Drawing.Color]::FromArgb(146, 64, 14) }
                "Warn"  { $statusPanel.BackColor = [System.Drawing.Color]::FromArgb(255, 237, 213); $lblStatus.ForeColor = [System.Drawing.Color]::FromArgb(154, 52, 18) }
                "Error" { $statusPanel.BackColor = [System.Drawing.Color]::FromArgb(254, 226, 226); $lblStatus.ForeColor = [System.Drawing.Color]::FromArgb(153, 27, 27) }
                default { $statusPanel.BackColor = [System.Drawing.Color]::FromArgb(238, 242, 255); $lblStatus.ForeColor = [System.Drawing.Color]::FromArgb(30, 58, 138) }
            }
        }

        if (($null -ne $Shared.PendingAsk) -and (-not $script:ShowingDialog)) {
            $script:ShowingDialog = $true
            $prompt = $Shared.PendingAsk
            $ans = [System.Windows.Forms.MessageBox]::Show(
                $form,
                "__BRAND__请求执行以下操作，是否允许？`n`n$prompt",
                "__BRAND__远程协助 · 安全确认",
                [System.Windows.Forms.MessageBoxButtons]::YesNo,
                [System.Windows.Forms.MessageBoxIcon]::Question
            )
            $Shared.AskResult = ($ans -eq [System.Windows.Forms.DialogResult]::Yes)
            $Shared.PendingAsk = $null
            $Shared.AskEvent.Set()
            $script:ShowingDialog = $false
        }

        if ($Shared.WorkerDone -and $Shared.AutoClose) {
            $script:ClosingTicks++
            if ($script:ClosingTicks -ge 12) {
                $form.Close()
            }
        }
    })
    $timer.Start()

    $form.Add_FormClosing({
        $timer.Stop()
        $Shared.Stop = $true
        $Shared.AskEvent.Set()
        try { if ($Shared.ActiveReq) { $Shared.ActiveReq.Abort() } } catch {}
    })

    $null = $form.ShowDialog()

    $Shared.Stop = $true
    $Shared.AskEvent.Set()
    try { if ($Shared.ActiveReq) { $Shared.ActiveReq.Abort() } } catch {}
    try { $ps.Stop() } catch {}
    try { $ps.Dispose() } catch {}
    try { $rs.Close(); $rs.Dispose() } catch {}
    Write-Host "[$(Get-Date -Format 'HH:mm:ss')] 监控窗口已关闭，远程协助通道已彻底断开。" -ForegroundColor Green
} else {
    Write-Host ""
    Write-Host "============================================================" -ForegroundColor Cyan
    Write-Host "  __BRAND__远程技术协助通道 (Remote Assist) — AES-256 端到端加密" -ForegroundColor Cyan
    Write-Host "============================================================" -ForegroundColor Cyan
    Write-Host "  加密方式 : AES-256-CBC + HMAC-SHA256 (密钥不经网络传输)" -ForegroundColor Gray
    Write-Host "  安全退出 : 随时按 Ctrl+C 或关闭本窗口即彻底断开，无任何残留" -ForegroundColor Green
    Write-Host "============================================================" -ForegroundColor Cyan
    Write-Host ""

    $rs = [runspacefactory]::CreateRunspace()
    $rs.Open()
    $ps = [powershell]::Create()
    $ps.Runspace = $rs
    $null = $ps.AddScript($WorkerCode).AddArgument($Shared).AddArgument($BaseUrl).AddArgument($Token).AddArgument($SessionKey)
    $handle = $ps.BeginInvoke()
    try {
        while (-not $Shared.WorkerDone) {
            $item = $null
            while ($Shared.Logs.TryDequeue([ref]$item)) {
                Write-Host $item
            }
            Start-Sleep -Milliseconds 120
        }
        $item = $null
        while ($Shared.Logs.TryDequeue([ref]$item)) {
            Write-Host $item
        }
    } finally {
        $Shared.Stop = $true
        try { if ($Shared.ActiveReq) { $Shared.ActiveReq.Abort() } } catch {}
        try { $ps.Stop(); $ps.Dispose(); $rs.Close(); $rs.Dispose() } catch {}
    }
}
'''
    return (
        script.replace("__BASE_URL__", base_url.rstrip("/"))
        .replace("__TOKEN__", token)
        .replace("__CONFIRM_VAL__", confirm_val)
        .replace("__GUI_VAL__", gui_val)
        .replace("__BRAND__", brand_safe)
    )


def render_unix_sh(base_url: str, token: str, confirm: bool = False, brand: str = "Remote Assist") -> str:
    confirm_val = "1" if confirm else "0"
    brand_safe = _clean_brand(brand)
    script = r'''#!/usr/bin/env bash
set -u

BASE_URL="__BASE_URL__"
TOKEN="__TOKEN__"
CONFIRM_MODE="__CONFIRM_VAL__"

if [ -z "${K:-}" ]; then
    printf '请输入端到端加密密钥 (K): '
    if [ -r /dev/tty ]; then
        read -r K </dev/tty || true
    else
        read -r K || true
    fi
fi
K="$(printf '%s' "$K" | tr -d '\r\n ')"
if [ -z "$K" ]; then
    printf '错误: 缺少加密密钥 K\n' >&2
    exit 1
fi

TMP_DIR="$(mktemp -d 2>/dev/null || mktemp -d -t remote_assist)"
cleanup() {
    rm -rf "$TMP_DIR" 2>/dev/null || true
    printf '\n[%s] 已安全退出远程协助通道，未保留任何后台进程。\n' "$(date +%H:%M:%S)"
}
trap cleanup EXIT INT TERM

ENC_HEX="$(printf '%s' "${K}:enc" | openssl dgst -sha256 | awk '{print $NF}' | tr -d '\r\n' | tr '[:upper:]' '[:lower:]')"
MAC_STR="$(printf '%s' "${K}:mac" | openssl dgst -sha256 | awk '{print $NF}' | tr -d '\r\n' | tr '[:upper:]' '[:lower:]')"

b64enc() {
    printf '%s' "$1" | base64 | tr -d '\r\n'
}

b64dec() {
    if printf '%s' "$1" | base64 -d >/dev/null 2>&1; then
        printf '%s' "$1" | base64 -d
    else
        printf '%s' "$1" | base64 -D
    fi
}

encrypt_file() {
    local in_f="$1"
    local out_f="$2"
    local iv_f="$TMP_DIR/_iv"
    local ct_f="$TMP_DIR/_ct"
    local ivct_f="$TMP_DIR/_ivct"
    local tag_f="$TMP_DIR/_tag"

    openssl rand 16 > "$iv_f"
    local iv_hex
    iv_hex="$(od -An -tx1 "$iv_f" | tr -d ' \t\r\n')"
    openssl enc -aes-256-cbc -K "$ENC_HEX" -iv "$iv_hex" -in "$in_f" -out "$ct_f"
    cat "$iv_f" "$ct_f" > "$ivct_f"
    openssl dgst -sha256 -hmac "$MAC_STR" -binary "$ivct_f" > "$tag_f"
    cat "$ivct_f" "$tag_f" > "$out_f"
    rm -f "$iv_f" "$ct_f" "$ivct_f" "$tag_f"
}

decrypt_file() {
    local in_f="$1"
    local out_f="$2"
    local total
    total="$(wc -c < "$in_f" | tr -d ' ')"
    if [ "$total" -lt 64 ] || [ "$(((total - 48) % 16))" -ne 0 ]; then
        return 1
    fi
    local ct_blocks=$(((total - 48) / 16))
    local ivct_blocks=$((ct_blocks + 1))

    local iv_f="$TMP_DIR/_div"
    local ct_f="$TMP_DIR/_dct"
    local ivct_f="$TMP_DIR/_divct"
    local tag_f="$TMP_DIR/_dtag"

    dd if="$in_f" bs=16 count=1 of="$iv_f" 2>/dev/null
    dd if="$in_f" bs=16 skip=1 count="$ct_blocks" of="$ct_f" 2>/dev/null
    dd if="$in_f" bs=16 count="$ivct_blocks" of="$ivct_f" 2>/dev/null
    dd if="$in_f" bs=16 skip="$ivct_blocks" count=2 of="$tag_f" 2>/dev/null

    local got_tag exp_tag iv_hex
    got_tag="$(od -An -tx1 "$tag_f" | tr -d ' \t\r\n' | tr '[:upper:]' '[:lower:]')"
    exp_tag="$(openssl dgst -sha256 -hmac "$MAC_STR" "$ivct_f" | awk '{print $NF}' | tr -d '\r\n' | tr '[:upper:]' '[:lower:]')"
    if [ "$got_tag" != "$exp_tag" ]; then
        rm -f "$iv_f" "$ct_f" "$ivct_f" "$tag_f"
        return 2
    fi

    iv_hex="$(od -An -tx1 "$iv_f" | tr -d ' \t\r\n')"
    openssl enc -d -aes-256-cbc -K "$ENC_HEX" -iv "$iv_hex" -in "$ct_f" -out "$out_f"
    local rc=$?
    rm -f "$iv_f" "$ct_f" "$ivct_f" "$tag_f"
    return "$rc"
}

unpack_envelope() {
    local plain_f="$1"
    local hdr_out="$2"
    local body_out="$3"
    local offset
    offset="$(awk 'BEGIN{b=0} /^$/{print b+1; exit} {b+=length($0)+1}' "$plain_f")"
    if [ -z "$offset" ]; then
        return 1
    fi
    awk '/^$/{exit} {print}' "$plain_f" > "$hdr_out"
    tail -c "+$((offset + 1))" "$plain_f" > "$body_out"
}

get_env_hdr() {
    local file="$1"
    local name="$2"
    awk -v k="$(printf '%s' "$name" | tr '[:upper:]' '[:lower:]')" '
        {
            sub(/\r$/, "")
            idx = index($0, ":")
            if (idx > 0) {
                hk = tolower(substr($0, 1, idx-1))
                if (hk == k) {
                    val = substr($0, idx+1)
                    sub(/^[ \t]+/, "", val)
                    print val
                    exit
                }
            }
        }
    ' "$file"
}

ask_approve() {
    if [ "$CONFIRM_MODE" != "1" ]; then
        return 0
    fi
    printf '\033[33m>>> 是否允许执行: %s ? [Y/n] \033[0m' "$1"
    local ans=""
    if [ -r /dev/tty ]; then
        read -r ans </dev/tty || true
    else
        read -r ans || true
    fi
    case "$ans" in
        ""|[Yy]*) return 0 ;;
        *) return 1 ;;
    esac
}

run_with_timeout() {
    local timeout_sec="$1"
    local work_dir="$2"
    local cmd_file="$3"
    local out_file="$4"

    (
        if [ -n "$work_dir" ] && [ -d "$work_dir" ]; then
            cd "$work_dir" || true
        fi
        bash "$cmd_file"
    ) >"$out_file" 2>&1 &
    local pid=$!

    local elapsed=0
    while kill -0 "$pid" 2>/dev/null; do
        if [ "$elapsed" -ge "$timeout_sec" ]; then
            kill -TERM "$pid" 2>/dev/null || true
            sleep 1
            kill -KILL "$pid" 2>/dev/null || true
            printf '\n[TIMEOUT after %ss]\n' "$timeout_sec" >>"$out_file"
            return 124
        fi
        sleep 1
        elapsed=$((elapsed + 1))
    done
    wait "$pid"
    return $?
}

OS_NAME="$(uname -s | tr '[:upper:]' '[:lower:]')"
HOST_B64="$(b64enc "$(hostname 2>/dev/null || echo unknown)")"
USER_B64="$(b64enc "$(whoami 2>/dev/null || echo unknown)")"
CWD_B64="$(b64enc "$(pwd)")"
ARCH_NAME="$(uname -m 2>/dev/null || echo unknown)"

printf '\n'
printf '\033[36m============================================================\033[0m\n'
printf '\033[36m  __BRAND__远程技术协助通道 (Remote Assist) — AES-256 端到端加密\033[0m\n'
printf '\033[36m============================================================\033[0m\n'
printf '  加密方式 : AES-256-CBC + HMAC-SHA256 (密钥不经网络传输)\n'
if [ "$CONFIRM_MODE" = "1" ]; then
    printf '  确认模式 : 开启 (每步操作前询问)\n'
else
    printf '  确认模式 : 关闭 (实时显示操作日志)\n'
fi
printf '\033[32m  安全退出 : 随时按 Ctrl+C 或关闭本窗口即彻底断开，无任何残留\033[0m\n'
printf '\033[36m============================================================\033[0m\n\n'

REG_PLAIN="$TMP_DIR/reg_plain"
REG_ENC="$TMP_DIR/reg_enc"
REG_RESP_ENC="$TMP_DIR/reg_resp_enc"
REG_RESP_PLAIN="$TMP_DIR/reg_resp_plain"
REG_HDR="$TMP_DIR/reg_hdr"
REG_BODY="$TMP_DIR/reg_body"

printf 'os: %s\nhost_b64: %s\nuser_b64: %s\ncwd_b64: %s\narch: %s\n\n' \
    "$OS_NAME" "$HOST_B64" "$USER_B64" "$CWD_B64" "$ARCH_NAME" > "$REG_PLAIN"
encrypt_file "$REG_PLAIN" "$REG_ENC"

REG_CODE="$(curl -sS --max-time 20 -o "$REG_RESP_ENC" -w "%{http_code}" \
    -X POST "$BASE_URL/api/register" \
    -H "X-Assist-Token: $TOKEN" \
    -H "Content-Type: application/octet-stream" \
    --data-binary @"$REG_ENC" 2>/dev/null || echo "000")"

if [ "$REG_CODE" != "200" ]; then
    printf '\033[31m[错误] 连接或认证失败 (HTTP %s)，请确认链接和密钥是否正确。\033[0m\n' "$REG_CODE"
    exit 1
fi

if ! decrypt_file "$REG_RESP_ENC" "$REG_RESP_PLAIN" || ! unpack_envelope "$REG_RESP_PLAIN" "$REG_HDR" "$REG_BODY"; then
    printf '\033[31m[错误] 服务端响应解密失败，密钥不匹配。\033[0m\n'
    exit 1
fi

CLIENT_ID="$(get_env_hdr "$REG_HDR" "client_id")"
printf '\033[32m[%s] 已建立端到端加密会话! 客户端 ID: %s — 等待__BRAND__指令...\033[0m\n' "$(date +%H:%M:%S)" "$CLIENT_ID"

FAIL_COUNT=0
while true; do
    POLL_ENC="$TMP_DIR/poll_enc"
    POLL_PLAIN="$TMP_DIR/poll_plain"
    ENV_HDR="$TMP_DIR/env_hdr"
    BODY_FILE="$TMP_DIR/poll_body"
    OUT_FILE="$TMP_DIR/task_out"
    RES_PLAIN="$TMP_DIR/res_plain"
    RES_ENC="$TMP_DIR/res_enc"
    rm -f "$POLL_ENC" "$POLL_PLAIN" "$ENV_HDR" "$BODY_FILE" "$OUT_FILE" "$RES_PLAIN" "$RES_ENC"

    HTTP_CODE="$(curl -sS --max-time 35 -o "$POLL_ENC" -w "%{http_code}" \
        -H "X-Assist-Token: $TOKEN" \
        "$BASE_URL/api/poll?client_id=$CLIENT_ID" 2>/dev/null || echo "000")"

    if [ "$HTTP_CODE" = "204" ]; then
        FAIL_COUNT=0
        continue
    fi
    if [ "$HTTP_CODE" = "401" ] || [ "$HTTP_CODE" = "403" ] || [ "$HTTP_CODE" = "404" ]; then
        printf '\033[33m[%s] 服务端会话已结束 (HTTP %s)，自动退出。\033[0m\n' "$(date +%H:%M:%S)" "$HTTP_CODE"
        break
    fi
    if [ "$HTTP_CODE" != "200" ]; then
        FAIL_COUNT=$((FAIL_COUNT + 1))
        if [ "$FAIL_COUNT" -ge 15 ]; then
            printf '\033[31m[%s] 连续失联超过 15 次，自动退出。\033[0m\n' "$(date +%H:%M:%S)"
            break
        fi
        printf '\033[33m[%s] 网络重连中 (%s/15, HTTP %s)...\033[0m\n' "$(date +%H:%M:%S)" "$FAIL_COUNT" "$HTTP_CODE"
        sleep 2
        continue
    fi

    FAIL_COUNT=0
    if ! decrypt_file "$POLL_ENC" "$POLL_PLAIN" || ! unpack_envelope "$POLL_PLAIN" "$ENV_HDR" "$BODY_FILE"; then
        printf '\033[31m[%s] [安全警告] 收到无法通过 HMAC/AES 校验的数据，已丢弃！\033[0m\n' "$(date +%H:%M:%S)"
        sleep 1
        continue
    fi

    TASK_ID="$(get_env_hdr "$ENV_HDR" "task_id")"
    TASK_TYPE="$(get_env_hdr "$ENV_HDR" "type")"
    PATH_B64="$(get_env_hdr "$ENV_HDR" "path_b64")"
    CWD_B64_IN="$(get_env_hdr "$ENV_HDR" "cwd_b64")"
    DESC_B64="$(get_env_hdr "$ENV_HDR" "desc_b64")"
    DESC_TEXT=""
    [ -n "$DESC_B64" ] && DESC_TEXT="$(b64dec "$DESC_B64")"
    TIMEOUT_SEC="$(get_env_hdr "$ENV_HDR" "timeout")"
    [ -z "$TIMEOUT_SEC" ] && TIMEOUT_SEC=60

    NOW="$(date +%H:%M:%S)"
    EXIT_CODE=0
    KIND="text"
    : > "$OUT_FILE"

    if [ "$TASK_TYPE" = "disconnect" ]; then
        printf '\033[32m[%s] [断开] __BRAND__已主动结束本次协助，感谢使用！\033[0m\n' "$NOW"
        printf 'exit_code: 0\nkind: text\n\nBYE' > "$RES_PLAIN"
        encrypt_file "$RES_PLAIN" "$RES_ENC"
        curl -sS --max-time 10 -X POST "$BASE_URL/api/result?client_id=$CLIENT_ID&task_id=$TASK_ID" \
            -H "X-Assist-Token: $TOKEN" -H "Content-Type: application/octet-stream" \
            --data-binary @"$RES_ENC" >/dev/null 2>&1 || true
        break
    elif [ "$TASK_TYPE" = "ping" ]; then
        printf 'PONG' > "$OUT_FILE"
    elif [ "$TASK_TYPE" = "exec" ]; then
        CMD_PREVIEW="$(cat "$BODY_FILE")"
        WORK_DIR=""
        [ -n "$CWD_B64_IN" ] && WORK_DIR="$(b64dec "$CWD_B64_IN")"
        [ -n "$DESC_TEXT" ] && printf '\033[36m[%s] [说明] %s\033[0m\n' "$NOW" "$DESC_TEXT"
        printf '\033[36m[%s] [EXEC] %s\033[0m\n' "$NOW" "$CMD_PREVIEW"
        if ! ask_approve "执行命令: ${DESC_TEXT:-$CMD_PREVIEW}"; then
            EXIT_CODE=126; KIND="error"
            printf 'User declined execution.' > "$OUT_FILE"
            printf '\033[33m[%s] [已拒绝]\033[0m\n' "$NOW"
        else
            set +e
            run_with_timeout "$TIMEOUT_SEC" "$WORK_DIR" "$BODY_FILE" "$OUT_FILE"
            EXIT_CODE=$?
            set -e
            BYTES="$(wc -c < "$OUT_FILE" | tr -d ' ')"
            printf '[%s] [DONE] exit=%s (%s bytes)\n' "$(date +%H:%M:%S)" "$EXIT_CODE" "$BYTES"
        fi
    elif [ "$TASK_TYPE" = "read" ]; then
        TARGET_PATH="$(b64dec "$PATH_B64")"
        printf '\033[36m[%s] [READ] %s\033[0m\n' "$NOW" "$TARGET_PATH"
        if ! ask_approve "读取文件: $TARGET_PATH"; then
            EXIT_CODE=126; KIND="error"
            printf 'User declined file read.' > "$OUT_FILE"
        elif [ -f "$TARGET_PATH" ]; then
            cp "$TARGET_PATH" "$OUT_FILE"
            KIND="binary"
            BYTES="$(wc -c < "$OUT_FILE" | tr -d ' ')"
            printf '[%s] [DONE] read %s bytes\n' "$(date +%H:%M:%S)" "$BYTES"
        else
            EXIT_CODE=1; KIND="error"
            printf 'File not found: %s' "$TARGET_PATH" > "$OUT_FILE"
        fi
    elif [ "$TASK_TYPE" = "write" ]; then
        TARGET_PATH="$(b64dec "$PATH_B64")"
        IN_BYTES="$(wc -c < "$BODY_FILE" | tr -d ' ')"
        printf '\033[36m[%s] [WRITE] %s (%s bytes)\033[0m\n' "$NOW" "$TARGET_PATH" "$IN_BYTES"
        if ! ask_approve "写入文件: $TARGET_PATH ($IN_BYTES bytes)"; then
            EXIT_CODE=126; KIND="error"
            printf 'User declined file write.' > "$OUT_FILE"
        else
            mkdir -p "$(dirname "$TARGET_PATH")" 2>/dev/null || true
            if cp "$BODY_FILE" "$TARGET_PATH" 2>"$OUT_FILE"; then
                printf 'WROTE %s bytes to %s' "$IN_BYTES" "$TARGET_PATH" > "$OUT_FILE"
                printf '[%s] [DONE] wrote %s bytes\n' "$(date +%H:%M:%S)" "$IN_BYTES"
            else
                EXIT_CODE=1; KIND="error"
            fi
        fi
    elif [ "$TASK_TYPE" = "screenshot" ]; then
        printf '\033[36m[%s] [SCREENSHOT] 正在截取当前屏幕...\033[0m\n' "$NOW"
        if ! ask_approve "截取当前屏幕"; then
            EXIT_CODE=126; KIND="error"
            printf 'User declined screenshot.' > "$OUT_FILE"
        else
            SHOT_PATH="$TMP_DIR/shot.png"
            rm -f "$SHOT_PATH"
            if command -v screencapture >/dev/null 2>&1; then
                if screencapture -x "$SHOT_PATH" 2>"$OUT_FILE" && [ -f "$SHOT_PATH" ]; then
                    mv "$SHOT_PATH" "$OUT_FILE"
                    KIND="binary"
                else
                    EXIT_CODE=1; KIND="error"
                    [ ! -s "$OUT_FILE" ] && printf 'screencapture failed (check macOS Screen Recording permission).' > "$OUT_FILE"
                fi
            elif command -v import >/dev/null 2>&1; then
                if import -window root "$SHOT_PATH" 2>"$OUT_FILE" && [ -f "$SHOT_PATH" ]; then
                    mv "$SHOT_PATH" "$OUT_FILE"
                    KIND="binary"
                else
                    EXIT_CODE=1; KIND="error"
                fi
            else
                EXIT_CODE=1; KIND="error"
                printf 'No screenshot tool available on this system.' > "$OUT_FILE"
            fi
        fi
    else
        EXIT_CODE=1; KIND="error"
        printf 'Unknown task type: %s' "$TASK_TYPE" > "$OUT_FILE"
    fi

    printf 'exit_code: %s\nkind: %s\n\n' "$EXIT_CODE" "$KIND" > "$RES_PLAIN"
    cat "$OUT_FILE" >> "$RES_PLAIN"
    encrypt_file "$RES_PLAIN" "$RES_ENC"

    curl -sS --max-time 60 -X POST "$BASE_URL/api/result?client_id=$CLIENT_ID&task_id=$TASK_ID" \
        -H "X-Assist-Token: $TOKEN" \
        -H "Content-Type: application/octet-stream" \
        --data-binary @"$RES_ENC" >/dev/null 2>&1 || true
done
'''
    return (
        script.replace("__BASE_URL__", base_url.rstrip("/"))
        .replace("__TOKEN__", token)
        .replace("__CONFIRM_VAL__", confirm_val)
        .replace("__BRAND__", brand_safe)
    )
