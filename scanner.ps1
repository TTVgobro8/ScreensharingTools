#requires -Version 5.1
<#
    JarWarden - Minecraft Mods Folder Auditor
    -------------------------------------------
    A hash-verification + heuristic scanner for .jar files sitting in a
    mods folder. Flags known-cheat signatures, obfuscation, and runtime
    injection patterns, then scores each file 0-100 and buckets it into
    a risk tier. Ships with a persistent trust cache, an optional HTML
    report, and a quarantine action for anything Critical/High.
#>

[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
[Console]::InputEncoding  = [System.Text.Encoding]::UTF8
$OutputEncoding           = [System.Text.Encoding]::UTF8
chcp 65001 | Out-Null
Clear-Host

# ───────────────────────────── Config paths ──────────────────────────────

$ConfigDir   = Join-Path $env:LOCALAPPDATA "JarWarden"
$CachePath   = Join-Path $ConfigDir "hash-cache.json"
$TrustPath   = Join-Path $ConfigDir "trusted.json"
$ReportDir   = Join-Path $ConfigDir "reports"
New-Item -ItemType Directory -Path $ConfigDir, $ReportDir -Force -ErrorAction SilentlyContinue | Out-Null

function Load-JsonFile {
    param([string]$Path, $Default)
    if (Test-Path $Path) {
        try { return (Get-Content -Raw $Path | ConvertFrom-Json) } catch { return $Default }
    }
    return $Default
}
function Save-JsonFile {
    param([string]$Path, $Object)
    try { $Object | ConvertTo-Json -Depth 6 | Set-Content -Path $Path -Encoding UTF8 } catch { }
}

$HashCache   = Load-JsonFile -Path $CachePath -Default @{}
$TrustedList = Load-JsonFile -Path $TrustPath -Default @()
if ($null -eq $HashCache)   { $HashCache   = @{} }
if ($null -eq $TrustedList) { $TrustedList = @() }
$HashCacheTable = @{}
if ($HashCache -is [PSCustomObject]) {
    foreach ($p in $HashCache.PSObject.Properties) { $HashCacheTable[$p.Name] = $p.Value }
} elseif ($HashCache -is [hashtable]) {
    $HashCacheTable = $HashCache
}

# ───────────────────────────── Presentation ──────────────────────────────

function Draw-Banner {
    $art = @"

     ╔═══════════════════════════════════════════════════════════╗
     ║                                                             ║
     ║      _  __     _       __        __             _          ║
     ║     | |/ /__ _| |_    \ \      / /_ _ _ __ __| | ___ _ __  ║
     ║     | ' // _`` | __|____\ \ /\ / / _`` | '__/ _`` |/ _ \ '_ \ ║
     ║     | . \ (_| | ||_____\ V  V / (_| | | | (_| |  __/ | | |║
     ║     |_|\_\__,_|\__|     \_/\_/ \__,_|_|  \__,_|\___|_| |_|║
     ║                                                             ║
     ║           mods-folder integrity & threat auditor            ║
     ╚═══════════════════════════════════════════════════════════╝

"@
    Write-Host $art -ForegroundColor Green
}

function Draw-Rule { param([int]$W=74,[string]$Ch="·",[ConsoleColor]$Color="DarkGray")
    Write-Host ($Ch * $W) -ForegroundColor $Color
}

function Draw-Bar {
    param([int]$Current,[int]$Total,[string]$Label,[ConsoleColor]$Color="Green")
    $width = 30
    $pct   = if ($Total -gt 0) { $Current / $Total } else { 0 }
    $filled = [int]([math]::Round($pct * $width))
    $bar = ("█" * $filled) + ("░" * ($width - $filled))
    $pctText = "{0,3}%" -f [int]($pct * 100)
    Write-Progress -Activity $Label -Status "$Current / $Total" -PercentComplete ([int]($pct*100))
    Write-Host "`r  [$bar] $pctText  $Label" -NoNewline -ForegroundColor $Color
}

Draw-Banner
Write-Host "  crafted by MeowTonynoh's toolkit, reforged" -ForegroundColor DarkGray
Write-Host ""
Draw-Rule
Write-Host ""

# ───────────────────────────── Input ──────────────────────────────

Write-Host "  Mods folder to audit " -NoNewline -ForegroundColor White
Write-Host "(blank = default .minecraft/mods): " -ForegroundColor DarkGray
$modsPath = Read-Host "  ›"

if ([string]::IsNullOrWhiteSpace($modsPath)) {
    $modsPath = "$env:USERPROFILE\AppData\Roaming\.minecraft\mods"
    Write-Host "  Using default → " -NoNewline -ForegroundColor DarkGray
    Write-Host $modsPath -ForegroundColor White
}
Write-Host ""

if (-not (Test-Path $modsPath -PathType Container)) {
    Write-Host "  ✗ That folder doesn't exist or isn't reachable." -ForegroundColor Red
    Write-Host "    Tried: $modsPath" -ForegroundColor DarkGray
    $null = $Host.UI.RawUI.ReadKey("NoEcho,IncludeKeyDown")
    exit 1
}

$jarFiles = @(Get-ChildItem -Path $modsPath -Filter *.jar -ErrorAction SilentlyContinue)
if ($jarFiles.Count -eq 0) {
    Write-Host "  ⚠ No .jar files found in that folder." -ForegroundColor Yellow
    $null = $Host.UI.RawUI.ReadKey("NoEcho,IncludeKeyDown")
    exit 0
}

Write-Host "  Located $($jarFiles.Count) jar file(s). Beginning audit…" -ForegroundColor Green
Write-Host ""

# ───────────────────────────── Detection rulebook ──────────────────────────────
# Each rule carries a category, a weight (contribution to the 0-100 risk score),
# and a list of substrings/patterns to look for. Kept in a table so new rules
# are just new rows, not new code paths.

$Rulebook = @(
    [PSCustomObject]@{ Category="Combat Automation"; Weight=18; Needles=@(
        "AutoCrystal","AutoAnchor","AutoTotem","AutoPot","AutoArmor","KillAura",
        "TriggerBot","AimAssist","SilentAim","CrystalAura","AnchorAura","BedAura",
        "AutoCrit","CritBypass","HoverTotem","InventoryTotem","StunSlam"
    )},
    [PSCustomObject]@{ Category="Movement / Physics Exploits"; Weight=15; Needles=@(
        "FlyHack","SpeedHack","BHop","AntiFall","NoFallDamage","StepHack",
        "WaterWalk","NoSlow","ScaffoldWalk","FastBridge","BoatFly","AirJump"
    )},
    [PSCustomObject]@{ Category="Vision / ESP"; Weight=12; Needles=@(
        "PlayerESP","MobESP","ItemESP","StorageESP","ChestESP","Tracers",
        "XRayHack","OreFinder","CaveFinder","NewChunks","WallHack"
    )},
    [PSCustomObject]@{ Category="Anti-Detection / Bypass"; Weight=20; Needles=@(
        "GrimBypass","VulcanBypass","MatrixBypass","AACBypass","WatchdogBypass",
        "PacketSpam","PacketCancel","SelfDestruct","HideClient","PingSpoof",
        "FakeLag","VelocitySpoof","AntiKB","NoKnockback"
    )},
    [PSCustomObject]@{ Category="Credential / Exfil Risk"; Weight=30; Needles=@(
        "TokenLogger","DiscordToken","SessionStealer","ReverseShell","C2Server",
        "Backdoor","KeyLogger","RemoteAccess","JNativeHook","GlobalScreen"
    )},
    [PSCustomObject]@{ Category="Known Cheat Client Package"; Weight=25; Needles=@(
        "meteordevelopment","net/ccbluex","liquidbounce","impactclient","aristois",
        "wtf/moonlight","xyz/greaj","com/cheatbreaker","com/moonsworth","rusherhack",
        "doomsdayclient","novaclient","vapeclient","riseclient","astolfo","konas"
    )},
    [PSCustomObject]@{ Category="Macro / Auto-Click"; Weight=8; Needles=@(
        "AutoClicker","DoubleClicker","ButterflyClick","JitterClick","WebMacro","Macro198"
    )}
)

$NeedleIndex = @{}
foreach ($rule in $Rulebook) {
    foreach ($n in $rule.Needles) { $NeedleIndex[$n] = $rule }
}
$AllNeedles = @($NeedleIndex.Keys)
$NeedleRegex = [regex]::new(
    '(?<![A-Za-z])(' + (($AllNeedles | ForEach-Object { [regex]::Escape($_) }) -join '|') + ')(?![A-Za-z])',
    [System.Text.RegularExpressions.RegexOptions]::Compiled
)

# ───────────────────────────── Scan helpers ──────────────────────────────

function Get-JarSHA256 { param([string]$Path) (Get-FileHash -Path $Path -Algorithm SHA256).Hash }

function Get-ZoneSource {
    param([string]$Path)
    $z = Get-Content -Raw -Stream Zone.Identifier $Path -ErrorAction SilentlyContinue
    if ($z -match "HostUrl=(.+)") {
        $u = $matches[1].Trim()
        switch -Regex ($u) {
            "modrinth\.com"    { return "Modrinth" }
            "curseforge\.com"  { return "CurseForge" }
            "github\.com"      { return "GitHub" }
            "discord(app)?\.com" { return "Discord" }
            "mediafire\.com"   { return "MediaFire" }
            "mega\.(nz|co\.nz)"{ return "MEGA" }
            "drive\.google\.com"{ return "Google Drive" }
            default { if ($u -match "https?://(?:www\.)?([^/]+)") { return $matches[1] }; return $u }
        }
    }
    return "Unknown"
}

function Query-Modrinth { param([string]$Hash)
    try {
        $v = Invoke-RestMethod -Uri "https://api.modrinth.com/v2/version_file/$Hash" -TimeoutSec 8 -ErrorAction Stop
        if ($v.project_id) {
            $p = Invoke-RestMethod -Uri "https://api.modrinth.com/v2/project/$($v.project_id)" -TimeoutSec 8 -ErrorAction Stop
            return @{ Name = $p.title; Slug = $p.slug }
        }
    } catch { }
    return $null
}

function Get-ClassNameStats {
    # Walks every .class entry (including nested META-INF/jars) and returns
    # obfuscation-relevant counters plus a small ASCII text sample.
    param([System.IO.Compression.ZipArchive]$Zip)

    $total = 0; $numeric = 0; $unicode = 0; $shortName = 0; $singleSeg = 0
    $sample = [System.Text.StringBuilder]::new()
    $sampleCap = 200000

    foreach ($entry in $Zip.Entries) {
        if ($entry.FullName -match "\.class$") {
            $total++
            $cn = [System.IO.Path]::GetFileNameWithoutExtension(($entry.FullName -split "/")[-1])
            if ($cn -match "^\d+$") { $numeric++ }
            if ($cn -match "[^\x00-\x7F]") { $unicode++ }
            if ($cn.Length -le 2 -and $cn -match "^[a-zA-Z]+$") { $shortName++ }
            $segs = ($entry.FullName -replace "\.class$","") -split "/"
            $consec = 0; $maxc = 0
            foreach ($s in $segs) { if ($s.Length -eq 1) { $consec++; if ($consec -gt $maxc){$maxc=$consec} } else { $consec=0 } }
            if ($maxc -ge 3) { $singleSeg++ }
        }
        if ($sample.Length -lt $sampleCap -and $entry.FullName -match "\.(class|json|MF)$" -and $entry.Length -lt 100000 -and $entry.Length -gt 0) {
            try {
                $st = $entry.Open(); $ms = New-Object System.IO.MemoryStream
                $st.CopyTo($ms); $st.Close()
                [void]$sample.Append([System.Text.Encoding]::ASCII.GetString($ms.ToArray()))
                $ms.Dispose()
            } catch { }
        }
    }

    return [PSCustomObject]@{
        Total=$total; Numeric=$numeric; Unicode=$unicode; ShortName=$shortName
        SingleSeg=$singleSeg; Sample=$sample.ToString()
    }
}

function Invoke-JarAudit {
    param([string]$Path)

    $hits          = [System.Collections.Generic.List[object]]::new()
    $behaviorFlags = [System.Collections.Generic.List[string]]::new()
    $score         = 0

    try {
        $zip = [System.IO.Compression.ZipFile]::OpenRead($Path)

        # gather nested jars (shaded dependencies) into the same sweep
        $allEntries = [System.Collections.Generic.List[object]]::new()
        foreach ($e in $zip.Entries) { $allEntries.Add($e) }
        $innerArchives = [System.Collections.Generic.List[object]]::new()
        foreach ($nj in ($zip.Entries | Where-Object { $_.FullName -match "^META-INF/jars/.+\.jar$" })) {
            try {
                $ns = $nj.Open(); $ms = New-Object System.IO.MemoryStream
                $ns.CopyTo($ms); $ns.Close(); $ms.Position = 0
                $iz = [System.IO.Compression.ZipArchive]::new($ms, [System.IO.Compression.ZipArchiveMode]::Read)
                $innerArchives.Add($iz)
                foreach ($ie in $iz.Entries) { $allEntries.Add($ie) }
            } catch { }
        }

        # needle scan across paths + decompiled-ish text content
        foreach ($entry in $allEntries) {
            foreach ($m in $NeedleRegex.Matches($entry.FullName)) {
                $rule = $NeedleIndex[$m.Value]
                $hits.Add([PSCustomObject]@{ Needle=$m.Value; Category=$rule.Category; Weight=$rule.Weight; Where="path" })
            }
            if ($entry.FullName -match '\.(class|json)$' -or $entry.FullName -match 'MANIFEST\.MF') {
                try {
                    $st = $entry.Open(); $ms2 = New-Object System.IO.MemoryStream
                    $st.CopyTo($ms2); $st.Close()
                    $text = [System.Text.Encoding]::ASCII.GetString($ms2.ToArray())
                    $ms2.Dispose()
                    foreach ($m in $NeedleRegex.Matches($text)) {
                        $rule = $NeedleIndex[$m.Value]
                        $hits.Add([PSCustomObject]@{ Needle=$m.Value; Category=$rule.Category; Weight=$rule.Weight; Where="content" })
                    }
                    if ($text -match "java/lang/Runtime" -and $text -match "getRuntime" -and $text -match "\bexec\b") {
                        $behaviorFlags.Add("Spawns OS processes via Runtime.exec()")
                    }
                    if ($text -match "HttpURLConnection" -and $text -match "openConnection" -and $text -match "FileOutputStream") {
                        $behaviorFlags.Add("Downloads and writes files at runtime")
                    }
                    if ($text -match "openConnection" -and $text -match "setDoOutput" -and $text -match "getOutputStream" -and $text -match "getProperty") {
                        $behaviorFlags.Add("Sends an HTTP POST - possible data exfiltration")
                    }
                } catch { }
            }
        }

        $stats = Get-ClassNameStats -Zip $zip
        foreach ($ia in $innerArchives) { try { $ia.Dispose() } catch { } }
        $zip.Dispose()

        if ($stats.Total -ge 8) {
            $numPct = [math]::Round(($stats.Numeric   / $stats.Total) * 100)
            $uniPct = [math]::Round(($stats.Unicode    / $stats.Total) * 100)
            $shtPct = [math]::Round(($stats.ShortName  / $stats.Total) * 100)
            $sngPct = [math]::Round(($stats.SingleSeg  / $stats.Total) * 100)

            if ($numPct -ge 20) { $behaviorFlags.Add("$numPct% of classes are pure numeric names"); $score += 8 }
            if ($uniPct -ge 10) { $behaviorFlags.Add("$uniPct% of classes use non-ASCII names"); $score += 10 }
            if ($shtPct -ge 20) { $behaviorFlags.Add("$shtPct% of classes are 1-2 letters long"); $score += 6 }
            if ($sngPct -ge 25) { $behaviorFlags.Add("$sngPct% of paths collapse to single-char packages (a/b/c)"); $score += 10 }

            foreach ($obf in @(
                @{N="Skidfuscator"; P="skidfuscator"}, @{N="Radon"; P="itzsomebody/radon"},
                @{N="Zelix KlassMaster"; P="zkmflow"}, @{N="Paramorphism"; P="paramorphism"},
                @{N="Caesium"; P="caesium obfuscator"}, @{N="Branchlock"; P="branchlock"}
            )) {
                if ($stats.Sample.ToLower().Contains($obf.P)) {
                    $behaviorFlags.Add("Bundled obfuscator fingerprint: $($obf.N)")
                    $score += 12
                }
            }
        }
    } catch { }

    foreach ($h in $hits) { $score += $h.Weight }
    foreach ($f in $behaviorFlags) {
        if ($f -match "Runtime\.exec|exfiltration") { $score += 15 }
    }
    $score = [math]::Min(100, $score)

    return [PSCustomObject]@{
        Path=$Path; Hits=$hits; BehaviorFlags=$behaviorFlags; Score=$score
    }
}

function Get-RiskTier {
    param([int]$Score)
    if ($Score -ge 55) { return "Critical" }
    if ($Score -ge 30) { return "High" }
    if ($Score -ge 10) { return "Medium" }
    if ($Score -gt 0)  { return "Low" }
    return "Clean"
}
function Get-TierColor {
    param([string]$Tier)
    switch ($Tier) {
        "Critical" { return "Red" }
        "High"     { return "Magenta" }
        "Medium"   { return "Yellow" }
        "Low"      { return "DarkYellow" }
        default    { return "Green" }
    }
}

# ───────────────────────────── Pass 1: hash trust check ──────────────────────────────

$verified = @()
$unknownSource = @()
$total = $jarFiles.Count
$i = 0

foreach ($jar in $jarFiles) {
    $i++
    Draw-Bar -Current $i -Total $total -Label "Checking hash trust: $($jar.Name)" -Color Cyan

    $hash = Get-JarSHA256 -Path $jar.FullName

    if ($TrustedList -contains $hash) {
        $verified += [PSCustomObject]@{ Name=$jar.Name; Hash=$hash; Source="Locally trusted" }
        continue
    }
    if ($HashCacheTable.ContainsKey($hash)) {
        $cached = $HashCacheTable[$hash]
        if ($cached.name) {
            $verified += [PSCustomObject]@{ Name=$jar.Name; Hash=$hash; Source="$($cached.name) (cached)" }
            continue
        }
    } else {
        $mr = Query-Modrinth -Hash $hash
        if ($mr) {
            $HashCacheTable[$hash] = @{ name = $mr.Name; slug = $mr.Slug }
            $verified += [PSCustomObject]@{ Name=$jar.Name; Hash=$hash; Source=$mr.Name }
            continue
        } else {
            $HashCacheTable[$hash] = @{ name = $null }
        }
    }

    $unknownSource += [PSCustomObject]@{ Name=$jar.Name; Hash=$hash; Origin=(Get-ZoneSource -Path $jar.FullName) }
}
Write-Progress -Activity "done" -Completed
Write-Host "`r$(' ' * 90)`r" -NoNewline;
Save-JsonFile -Path $CachePath -Object $HashCacheTable

# ───────────────────────────── Pass 2: deep audit (unverified only) ──────────────────────────────

$auditResults = @()
$i = 0
foreach ($jar in $jarFiles) {
    $i++
    Draw-Bar -Current $i -Total $total -Label "Deep-auditing: $($jar.Name)" -Color Yellow

    if ($verified.Name -contains $jar.Name) { continue }
    $r = Invoke-JarAudit -Path $jar.FullName
    $tier = Get-RiskTier -Score $r.Score
    $auditResults += [PSCustomObject]@{
        Name=$jar.Name; Score=$r.Score; Tier=$tier
        Hits=$r.Hits; BehaviorFlags=$r.BehaviorFlags; FullPath=$jar.FullName
    }
}
Write-Progress -Activity "done" -Completed
Write-Host "`r$(' ' * 90)`r" -NoNewline;
Write-Host ""

# ───────────────────────────── Display: results table ──────────────────────────────

Draw-Rule
Write-Host "  RESULTS" -ForegroundColor White
Draw-Rule
Write-Host ""

if ($verified.Count -gt 0) {
    Write-Host "  ✓ Trusted ($($verified.Count))" -ForegroundColor Green
    foreach ($v in $verified) {
        Write-Host ("    {0,-42} {1}" -f $v.Name, $v.Source) -ForegroundColor DarkGray
    }
    Write-Host ""
}

$byTier = $auditResults | Group-Object Tier
$tierOrder = @("Critical","High","Medium","Low","Clean")

foreach ($tierName in $tierOrder) {
    $group = $byTier | Where-Object { $_.Name -eq $tierName }
    if (-not $group) { continue }
    $color = Get-TierColor -Tier $tierName
    Write-Host "  ▣ $tierName risk ($($group.Count))" -ForegroundColor $color
    Write-Host ""
    foreach ($mod in ($group.Group | Sort-Object Score -Descending)) {
        Write-Host ("    ┌─ {0}  " -f $mod.Name) -ForegroundColor $color -NoNewline
        Write-Host ("[score {0}]" -f $mod.Score) -ForegroundColor White
        $catGroups = $mod.Hits | Group-Object Category
        foreach ($cg in $catGroups) {
            $needles = ($cg.Group.Needle | Select-Object -Unique) -join ", "
            Write-Host "    │  $($cg.Name): " -ForegroundColor DarkGray -NoNewline
            Write-Host $needles -ForegroundColor White
        }
        foreach ($bf in $mod.BehaviorFlags) {
            Write-Host "    │  ⚑ " -ForegroundColor $color -NoNewline
            Write-Host $bf -ForegroundColor Gray
        }
        Write-Host "    └───" -ForegroundColor $color
        Write-Host ""
    }
}

if ($unknownSource.Count -gt 0) {
    Write-Host "  ? Unverified origin, no findings ($($unknownSource.Count))" -ForegroundColor Yellow
    foreach ($u in $unknownSource) {
        if ($auditResults.Name -contains $u.Name) { continue }
        Write-Host ("    {0,-42} from {1}" -f $u.Name, $u.Origin) -ForegroundColor DarkGray
    }
    Write-Host ""
}

# ───────────────────────────── Summary table ──────────────────────────────

Draw-Rule
Write-Host "  SUMMARY" -ForegroundColor White
Draw-Rule

$summaryRows = foreach ($t in $tierOrder) {
    $c = ($auditResults | Where-Object { $_.Tier -eq $t }).Count
    [PSCustomObject]@{ Tier=$t; Count=$c }
}
$summaryRows += [PSCustomObject]@{ Tier="Trusted (hash-verified)"; Count=$verified.Count }
$summaryRows | Format-Table -AutoSize | Out-String | Write-Host

$critHigh = @($auditResults | Where-Object { $_.Tier -in @("Critical","High") })

# ───────────────────────────── Actions ──────────────────────────────

if ($critHigh.Count -gt 0) {
    Write-Host "  $($critHigh.Count) file(s) scored Critical/High risk." -ForegroundColor Red
    Write-Host "  Move them to a quarantine subfolder? [y/N]: " -NoNewline -ForegroundColor Yellow
    $ans = Read-Host
    if ($ans -match "^(y|yes)$") {
        $qDir = Join-Path $modsPath "_quarantine"
        New-Item -ItemType Directory -Path $qDir -Force -ErrorAction SilentlyContinue | Out-Null
        foreach ($m in $critHigh) {
            try {
                Move-Item -Path $m.FullPath -Destination (Join-Path $qDir $m.Name) -Force
                Write-Host "    moved → $($m.Name)" -ForegroundColor DarkGray
            } catch {
                Write-Host "    failed to move $($m.Name): $_" -ForegroundColor Red
            }
        }
        Write-Host "  Quarantined into: $qDir" -ForegroundColor Green
    }
    Write-Host ""
}

Write-Host "  Save an HTML report to disk? [y/N]: " -NoNewline -ForegroundColor Cyan
$ans2 = Read-Host
if ($ans2 -match "^(y|yes)$") {
    $stamp = Get-Date -Format "yyyy-MM-dd_HH-mm-ss"
    $reportPath = Join-Path $ReportDir "jarwarden-$stamp.html"

    $rowsHtml = foreach ($m in ($auditResults | Sort-Object Score -Descending)) {
        $needleList = ($m.Hits.Needle | Select-Object -Unique) -join ", "
        $flagList   = $m.BehaviorFlags -join "; "
        $color = switch ($m.Tier) { "Critical"{"#d33"} "High"{"#b33cd6"} "Medium"{"#d6b33c"} "Low"{"#8a8a3c"} default{"#3cb371"} }
        "<tr><td>$($m.Name)</td><td style='color:$color;font-weight:bold'>$($m.Tier)</td><td>$($m.Score)</td><td>$needleList</td><td>$flagList</td></tr>"
    }
    $verifiedHtml = foreach ($v in $verified) { "<tr><td>$($v.Name)</td><td colspan='4'>$($v.Source)</td></tr>" }

    $html = @"
<!DOCTYPE html><html><head><meta charset='utf-8'><title>JarWarden Report $stamp</title>
<style>
 body{font-family:Segoe UI,Arial,sans-serif;background:#111;color:#ddd;padding:24px}
 h1{color:#4caf50} table{border-collapse:collapse;width:100%;margin-top:12px}
 td,th{border:1px solid #333;padding:6px 10px;text-align:left;font-size:13px}
 th{background:#1c1c1c;color:#4caf50}
</style></head><body>
<h1>JarWarden Report</h1>
<p>Folder: $modsPath &nbsp;|&nbsp; Generated: $stamp &nbsp;|&nbsp; Files scanned: $total</p>
<h2>Flagged / Scored</h2>
<table><tr><th>File</th><th>Tier</th><th>Score</th><th>Signatures</th><th>Behavior flags</th></tr>
$($rowsHtml -join "`n")
</table>
<h2>Hash-Verified / Trusted</h2>
<table><tr><th>File</th><th colspan='4'>Source</th></tr>
$($verifiedHtml -join "`n")
</table>
</body></html>
"@
    $html | Set-Content -Path $reportPath -Encoding UTF8
    Write-Host "  Saved → $reportPath" -ForegroundColor Green
}

Write-Host ""
Draw-Rule
Write-Host "  Scan complete." -ForegroundColor Green
Write-Host ""
Write-Host "  Tip: mark a file as permanently trusted by adding its SHA-256" -ForegroundColor DarkGray
Write-Host "  hash to: $TrustPath" -ForegroundColor DarkGray
Write-Host ""
Write-Host "Press any key to exit..." -ForegroundColor DarkGray
$null = $Host.UI.RawUI.ReadKey("NoEcho,IncludeKeyDown")
