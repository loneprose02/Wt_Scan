<#
Wt_Scan / WalletScan.ps1 - Crypto Wallet & Broker-Site Detector for Windows (read-only recon tool)
Detects installed crypto wallets (15 desktop apps + browser extensions)
and checks browser history for visits to a configurable list of broker/trading domains.
READ-ONLY: it never modifies, deletes, or exfiltrates anything.

Usage:
  powershell -ExecutionPolicy Bypass -File .\WalletScan.ps1
  powershell -ExecutionPolicy Bypass -File .\WalletScan.ps1 -AllUsers
  powershell -ExecutionPolicy Bypass -File .\WalletScan.ps1 -AllUsers -Out "$env:TEMP\report.txt"
#>
param(
    [switch]$AllUsers,
    [string]$Out = ""
)

$ErrorActionPreference = 'SilentlyContinue'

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

# ---------- Output: console + report log (same text goes to both) ----------
$script:report = New-Object System.Collections.Generic.List[string]
function Out-Scan($text, $fg) {
    $script:report.Add($text)
    if ($fg) { Write-Host $text -ForegroundColor $fg } else { Write-Host $text }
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
$walletKeywords = '(enkrypt|metamask|phantom|keplr|trustin|coinbase\s*wallet|petra|temple|suiet|nightly|xverse|leather|rabby|okx|bitget|solflare|backpack|braavos|argent|hiro|uniswap|myetherwallet)'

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

# ---------- Header ----------
Out-Scan ("=" * 72)
Out-Scan ("WT_SCAN REPORT | Host: $env:COMPUTERNAME | Date: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')")
Out-Scan ("=" * 72)

# Global counters
$script:cntWalletHits   = 0
$script:cntExtHits     = 0
$script:cntBrokerHits  = 0

foreach ($T in $targets) {
    Out-Scan ""
    Out-Scan ("##############  USER: $($T.Name)  ##############")

    # ---------- [1] Desktop wallets ----------
    Out-Scan ""
    Out-Scan "--- [1] DESKTOP WALLETS (checked: $($wallets.Count)) ---"

    $wFoundDetails = New-Object System.Collections.Generic.List[string]
    $wMissingNames = @()

    foreach ($w in $wallets.GetEnumerator()) {
        $path = Join-Path $T.AppData $w.Value
        if (-not (Test-Path -LiteralPath $path)) { $wMissingNames += $w.Key; continue }

        $files  = @(Get-ChildItem -LiteralPath $path -File -Recurse)
        $sizeMB = [math]::Round(($files | Measure-Object Length -Sum).Sum / 1MB, 2)

        # Critical files that may hold seeds/keys
        $keyFiles = @()
        foreach ($f in $files) {
            switch -regex ($f.Name.ToLower()) {
                '^(seed|info)\.seco$|^exodus\.wallet(\.(json|seco))?$|\.wallet\.dat$|^default_wallet\.wallet$|^wallet\.(dat|json)$|^nunchuk\.sqlite$|\.mv\.db$|\.db3?$|^00000[0-9]{3}\.log$|^current$|^MANIFEST-[0-9]+$' {
                    if ($keyFiles -notcontains $f.Name) { $keyFiles += $f.Name }
                }
                '^0*1?[0-9]?[0-9]{3}\.(ldb|log)$' { if ($keyFiles -notcontains '<leveldb-files>') { $keyFiles += '<leveldb-files>' } }
            }
        }
        if ($keyFiles.Count -eq 0) { $keyFiles = @('(generic)') }

        $lastStr = ''
        $sorted  = $files | Sort-Object LastWriteTime -Descending
        if ($sorted) { $lastStr = $sorted[0].LastWriteTime.ToString('yyyy-MM-dd HH:mm') }
        $wFoundDetails.Add(("  [+] {0} -- path: {1}" -f ('{0,-17}' -f $w.Key), $path))
        $wFoundDetails.Add(("      files: {0} | size: {1} MB | last write: {2} | key files: {3}" -f $files.Count, $sizeMB, $lastStr, ($keyFiles -join ', ')))
        $script:cntWalletHits++
    }

    if ($wFoundDetails.Count -gt 0) {
        foreach ($l in $wFoundDetails) { Out-Scan $l Green }
    } else {
        Out-Scan "  (none installed)" DarkGray
    }
    Out-Scan ("  Not installed ({0}): {1}" -f $wMissingNames.Count, ($wMissingNames -join ', ')) DarkGray

    # ---------- [2] Browser wallet extensions ----------
    Out-Scan ""
    Out-Scan "--- [2] BROWSER WALLET EXTENSIONS ---"

    $browsers = @(
        @{ Full = Join-Path $T.LocalAppData 'Google\Chrome\User Data';               Short = 'Chrome' }
        @{ Full = Join-Path $T.LocalAppData 'Microsoft\Edge\User Data';              Short = 'Edge' }
        @{ Full = Join-Path $T.LocalAppData 'BraveSoftware\Brave-Browser\User Data';Short = 'Brave' }
        @{ Full = Join-Path $T.AppData   'Mozilla\Firefox';                          Short = 'Firefox' }
    )
    $browsers = $browsers | Where-Object { Test-Path $_.Full }
    $anyExt = $false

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
                            if (-not $anyExt) { $anyExt = $true }
                            Out-Scan ("  [+] Firefox/{0} :: ""{1}"" (id={2})" -f $prof.Name, $add.defaultLocale.name, $add.id) Green
                            $script:cntExtHits++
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
                    if (-not $anyExt) { $anyExt = $true }
                    $les = Join-Path $prof.FullName "Local Extension Settings\$($id.Name)"  # encrypted LevelDB vault lives here
                    $hasLes = Test-Path $les
                    Out-Scan ("  [+] {0}/{1} :: ""{2}"" v{3} (id={4}) leveldb-vault={5}" -f $br.Short, $prof.Name, $n, $ver.Name, $id.Name, $(if($hasLes){'YES'}else{'no'})) Green
                    $script:cntExtHits++
                }
            }
        }
    }
    if (-not $anyExt) { Out-Scan "  (no wallet extensions found)" DarkGray }

    # ---------- [3] Broker domains in browser history ----------
    Out-Scan ""
    Out-Scan ("--- [3] BROKER/TRADING DOMAINS IN HISTORY (checked: $($brokerDomains.Count)) ---")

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
    $hitDomainsOverall = @{}

    foreach ($hf in $historyFiles) {
        # Copy the file first, then read the copy (live file is locked by the browser)
        $tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("ws_hist_" + [guid]::NewGuid().ToString('N').Substring(0,8) + ".db")
        Copy-Item -LiteralPath $hf.File -Destination $tmp -Force
        $bytes = [System.IO.File]::ReadAllBytes($tmp)
        Remove-Item $tmp -Force

        Write-Host ("  [*] scanning history {0}/{1} ({2:N1} MB) ..." -f $hf.Browser, $hf.Profile, ($bytes.Length / 1MB)) -ForegroundColor Yellow

        # Single regex pass over all domains at once
        $foundHere = @{}
        foreach ($enc in @([System.Text.Encoding]::ASCII, [System.Text.Encoding]::Unicode)) {
            $text = $enc.GetString($bytes)
            foreach ($m in [regex]::Matches($text, $brokerRx)) {
                $core = $m.Value.ToLower()
                if (-not $foundHere[$core]) { $foundHere[$core] = @{ Count = 0; Sample = '' } }
                $foundHere[$core].Count++
                if ($foundHere[$core].Sample -eq '') {
                    # Grab a sample URL around the hit (strip binary control bytes from SQLite raw data)
                    $start = [Math]::Max(0, $m.Index - 250)
                    $chunk = $text.Substring($start, [Math]::Min(500, $text.Length - $start))
                    if ($chunk -match ('(?<url>https?://[^\s"''<>]{5,200}' + [regex]::Escape($core) + '[^\s"''<>]{0,100})')) {
                        $foundHere[$core].Sample = ($Matches.url -replace '[\x00-\x1F\x7F]', '')
                    }
                    if ($foundHere[$core].Sample.Length -gt 160) { $foundHere[$core].Sample = $foundHere[$core].Sample.Substring(0,160) }
                }
            }
        }
        $bytes = $null

        if ($foundHere.Count -gt 0) {
            Out-Scan ("  >> visited from {0}/{1}:" -f $hf.Browser, $hf.Profile) Cyan
            foreach ($d in $brokerDomains) {
                $core = ($d -replace '^www\.','').ToLower()
                $e = $foundHere[$core]
                if ($e) {
                    Out-Scan ("     [+] {0}  ({1} visits)  e.g. {2}" -f ('{0,-21}' -f $core), $e.Count, $e.Sample) Green
                    if (-not $hitDomainsOverall[$core]) { $hitDomainsOverall[$core] = $true; $script:cntBrokerHits++ }
                }
            }
            $missList = @($brokerDomains | ForEach-Object { ($_ -replace '^www\.','').ToLower() } | Where-Object { -not $foundHere[$_] })
            if ($missList.Count -gt 0) {
                Out-Scan ("     not visited here ({0}): {1}" -f $missList.Count, ($missList -join ', ')) DarkGray
            }
        }
    }
    if ($script:cntBrokerHits -eq 0) {
        Out-Scan "  (no broker domains found in any browser history)" DarkGray
    }
}

# ---------- Footer ----------
[int]$elapsedSec = $script:sw.Elapsed.TotalSeconds
Out-Scan ""
Out-Scan ("=" * 72)
Out-Scan ("TOTALS  |  users scanned: {0}  |  desktop wallets: {1}  |  wallet extensions: {2}  |  broker domains visited: {3}/{4}  |  elapsed: {5}s" -f `
    $targets.Count, $script:cntWalletHits, $script:cntExtHits, $script:cntBrokerHits, $brokerDomains.Count, $elapsedSec) Cyan
Out-Scan ("=" * 72)

if ($Out) {
    # Save a clean UTF-8 (with BOM) report readable on any Windows
    $dir = Split-Path $Out -Parent
    if ($dir -and -not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    $full = if ([System.IO.Path]::IsPathRooted($Out)) { $Out } else { Join-Path $PWD.ProviderPath $Out }
    [System.IO.File]::WriteAllLines($full, $script:report, (New-Object System.Text.UTF8Encoding $true))
    Write-Host "[+] Report saved to: $full" -ForegroundColor Green
}
