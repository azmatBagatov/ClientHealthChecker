#Requires -Version 5.1
<#
.SYNOPSIS
    Client Checker by VER-IT – findet heraus, warum ein Windows-PC langsam oder dauerhaft ausgelastet ist.

.DESCRIPTION
    1. Live-Messung: CPU, Arbeitsspeicher und Datenträger – und welche Programme wie viel davon verbrauchen.
    2. Prüft die typischen Bremsen: HDD statt SSD, voller Speicher, zu wenig RAM, volle Autostart-Liste,
       mehrere Virenscanner, unerwünschte Programme, Windows Update, Energiesparmodus, CPU-Drosselung,
       Datenträgerfehler, Abstürze, hängende Programme, Startzeit, Treiber sowie WLAN und Internet.
    3. Zeigt die wahrscheinlichsten Ursachen mit konkreter Empfehlung und erstellt einen HTML-Bericht (Dark Mode).

    Das Skript ändert nichts am System. Es liest nur.

.PARAMETER Sekunden
    Dauer der Live-Messung (Standard 60). Hängt der PC nur zeitweise: länger messen, z. B. 180.

.PARAMETER Kunde
    Name für den Berichtstitel, z. B. "Mama" oder ein Kundenname.

.PARAMETER ReportPath
    Ordner für die Berichte. Standard: Unterordner "Berichte" neben dem Skript.

.PARAMETER OhneNetzwerk
    WLAN- und Internetprüfung überspringen.

.PARAMETER Detailliert
    In der Konsole alle Prüfungen anzeigen statt nur Auffälligkeiten.

.PARAMETER NoOpen
    HTML-Bericht am Ende nicht automatisch öffnen.

.EXAMPLE
    .\Client-Check.ps1

.EXAMPLE
    .\Client-Check.ps1 -Kunde "Mama" -Sekunden 120

.EXAMPLE
    powershell.exe -ExecutionPolicy Bypass -File .\Client-Check.ps1 -NoOpen

.NOTES
    Client Checker by VER-IT – Created by Maximilian Verbaast
    In einer PowerShell "Als Administrator" ausführen, sonst fehlen einige Prüfungen.
    Während der Messung den PC so lassen, wie er langsam ist (Programme offen lassen).
    Windows 10/11 mit Windows PowerShell 5.1 oder PowerShell 7.
#>
[CmdletBinding()]
param(
    [ValidateRange(10, 900)][int]$Sekunden = 60,
    [string]$Kunde,
    [string]$ReportPath = $(if ($PSScriptRoot) { Join-Path $PSScriptRoot 'Berichte' } else { Join-Path $env:TEMP 'ClientCheck' }),
    [switch]$OhneNetzwerk,
    [switch]$Detailliert,
    [switch]$NoOpen
)

$ScriptVersion = '1.0'
$BrandName     = 'Client Checker by VER-IT'
$BrandAuthor   = 'Created by Maximilian Verbaast'
$startTime     = Get-Date
$ProgressPreference = 'SilentlyContinue'

#region Einstellungen ---------------------------------------------------------------------------
$Config = @{
    IntervallSek   = 2      # Abstand der Messpunkte in Sekunden
    CpuWarn        = 50     # Ø CPU-Auslastung in % während der Messung
    CpuCrit        = 80
    RamWarn        = 80     # Ø RAM-Belegung in %
    RamCrit        = 90
    CommitWarn     = 90     # Zugesicherter Speicher (RAM + Auslagerungsdatei) in %
    PagingWarn     = 500    # Seiten/s, die vom Datenträger nachgeladen werden (Auslagern)
    DiskBusyWarn   = 60     # Ø Aktivzeit des Systemlaufwerks in %
    DiskBusyCrit   = 90
    DiskLatWarn    = 30     # Ø Antwortzeit des Systemlaufwerks in ms
    DiskLatCrit    = 100
    ThrottleWarn   = 60     # Prozessorleistung unter Last unter x % = Drosselung
    FreeWarnGB     = 25     # Freier Platz auf dem Windows-Laufwerk
    FreeCritGB     = 10
    FreeWarnPct    = 10
    FreeCritPct    = 5
    RamMinWarnGB   = 8      # Verbauter Arbeitsspeicher
    RamMinCritGB   = 4
    Win11MinBuild  = 26200  # Ältere Windows-11-Versionen (Home/Pro) bekommen keine Updates mehr (26200 = 25H2)
    UptimeWarnDays = 7
    UpdateWarnDays = 45
    AutostartWarn  = 12     # Mehr aktive Autostart-Einträge = Warnung
    BootWarnSec    = 90     # Ø Startzeit laut Windows-Startmessung
    BootCritSec    = 180
    EventDays      = 14     # Ereignisprotokolle der letzten x Tage
    TempWarnGB     = 3
    WlanWarnPct    = 50     # WLAN-Signal unter x %
    PingWarnMs     = 80     # Ping ins Internet
    KeepReports    = 20     # So viele Berichte bleiben im Berichtsordner
    TopN           = 10     # Einträge in den Top-Listen
}
#endregion

#region Wissen: bekannte Prozesse, Dienste und unerwünschte Programme --------------------------
$ProcDefs = @{
    Defender   = @{ Kind = 'AV-MS';   Label = 'Microsoft Defender (Virenschutz)'; Tipp = 'Läuft gerade ein Scan oder ein Signatur-Update, ist die Last normal und hört von selbst auf. Bleibt sie dauerhaft hoch: prüfen, ob ein zweiter Virenscanner installiert ist (siehe Sicherheit), und einen vollständigen Scan einmal komplett durchlaufen lassen.' }
    Suche      = @{ Kind = 'Index';   Label = 'Windows-Suche (Indizierung)'; Tipp = 'Der Suchindex wird aufgebaut, z. B. nach vielen neuen Dateien oder einem großen Outlook-Postfach. Läuft das tagelang: Einstellungen > Datenschutz und Sicherheit > Windows durchsuchen > "Klassisch" wählen und große Ordner ausschließen.' }
    Update     = @{ Kind = 'Update';  Label = 'Windows Update'; Tipp = 'Windows lädt oder installiert gerade Updates. PC eingeschaltet lassen, bis es fertig ist, danach neu starten. Die Last ist vorübergehend.' }
    OfficeUpd  = @{ Kind = 'Update';  Label = 'Microsoft Office (Klick-und-Los / Update)'; Tipp = 'Office aktualisiert sich gerade. Vorübergehend.' }
    Updater    = @{ Kind = 'Update';  Label = 'Hintergrund-Updater'; Tipp = 'Ein Programm aktualisiert sich gerade. Vorübergehend.' }
    Wartung    = @{ Kind = 'Wartung'; Label = 'Windows-Wartung / Kompatibilitätsprüfung'; Tipp = 'Läuft zeitweise im Hintergrund und endet von selbst. Harmlos.' }
    OneDrive   = @{ Kind = 'Sync';    Label = 'OneDrive-Synchronisierung'; Tipp = 'OneDrive lädt Dateien hoch oder herunter. Status über das Wolkensymbol in der Taskleiste prüfen, dort bei Bedarf "Synchronisierung anhalten".' }
    Chrome     = @{ Kind = 'Browser'; Label = 'Google Chrome'; Tipp = 'Viele offene Tabs und Erweiterungen kosten CPU und RAM. Ungenutzte Tabs schließen, Erweiterungen unter chrome://extensions ausmisten. Welcher Tab bremst, zeigt der Chrome-Task-Manager (Umschalt+Esc).' }
    Edge       = @{ Kind = 'Browser'; Label = 'Microsoft Edge'; Tipp = 'Viele Tabs und Erweiterungen kosten CPU und RAM. In Edge unter Einstellungen > System und Leistung den Effizienzmodus und schlafende Registerkarten einschalten. Welcher Tab bremst, zeigt Umschalt+Esc.' }
    Firefox    = @{ Kind = 'Browser'; Label = 'Mozilla Firefox'; Tipp = 'Viele Tabs und Erweiterungen kosten CPU und RAM. Welcher Tab bremst, zeigt about:processes.' }
    Browser    = @{ Kind = 'Browser'; Label = 'Webbrowser'; Tipp = 'Viele Tabs und Erweiterungen kosten CPU und RAM. Ungenutzte Tabs schließen und Erweiterungen prüfen.' }
    Teams      = @{ Kind = 'App';     Label = 'Microsoft Teams'; Tipp = 'Braucht viel Arbeitsspeicher. Wenn nicht gebraucht: beenden und unter Einstellungen > Apps > Autostart ausschalten.' }
    Outlook    = @{ Kind = 'App';     Label = 'Microsoft Outlook'; Tipp = 'Hohe Last meist beim Synchronisieren großer Postfächer oder durch Add-Ins. Add-Ins unter Datei > Optionen > Add-Ins prüfen.' }
    Dwm        = @{ Kind = 'Grafik';  Label = 'Desktop-Fenster-Manager (Grafik)'; Tipp = 'Dauerhaft hohe Last deutet auf ein Grafiktreiber-Problem hin. Grafiktreiber beim PC-Hersteller oder bei Intel/AMD/NVIDIA aktualisieren.' }
    System     = @{ Kind = 'Kernel';  Label = 'Windows-Kernel und Treiber'; Tipp = 'Hohe Last kommt meist von einem Treiber oder einem Datenträgerproblem. Treiber (Chipsatz, Grafik, WLAN) aktualisieren und die Datenträgerprüfungen in diesem Bericht ansehen.' }
    MemComp    = @{ Kind = 'RAM';     Label = 'Speicherkomprimierung'; Tipp = 'Windows komprimiert den Arbeitsspeicher, weil er knapp wird. Zeichen für zu wenig RAM oder zu viele offene Programme.' }
    Wmi        = @{ Kind = 'Messung'; Label = 'WMI-Dienst'; Tipp = 'Wird teilweise von dieser Messung selbst belastet. Ist er auch ohne Skript dauerhaft hoch: Hersteller- oder Überwachungstools prüfen.' }
    Explorer   = @{ Kind = 'Shell';   Label = 'Windows-Explorer'; Tipp = 'Hohe Last oft durch Shell-Erweiterungen, Ordner mit vielen Vorschaubildern oder nicht erreichbare Netzlaufwerke. Kurzfristig hilft: Task-Manager > Windows-Explorer > Neu starten.' }
    Audio      = @{ Kind = 'Treiber'; Label = 'Windows-Audio'; Tipp = 'Audioverbesserungen ausschalten (Einstellungen > System > Sound > Ausgabegerät > Audioverbesserungen "Aus") und den Audiotreiber aktualisieren.' }
    Spooler    = @{ Kind = 'Druck';   Label = 'Druckwarteschlange'; Tipp = 'Meist ein hängender Druckauftrag: Einstellungen > Bluetooth und Geräte > Drucker und Scanner > Drucker > Druckwarteschlange öffnen und Aufträge abbrechen.' }
    Vm         = @{ Kind = 'VM';      Label = 'Virtuelle Maschine / WSL / Docker'; Tipp = 'Eine VM, WSL oder Docker läuft im Hintergrund. Wenn nicht gebraucht: beenden.' }
    FremdAV    = @{ Kind = 'AV';      Label = 'Virenschutz eines Drittanbieters'; Tipp = 'Oft eine vorinstallierte Testversion (z. B. McAfee, Norton). Wenn abgelaufen oder nicht bewusst gekauft: unter Einstellungen > Apps deinstallieren – Microsoft Defender übernimmt automatisch.' }
    Runtime    = @{ Kind = 'App';     Label = 'Runtime Broker (Store-Apps)'; Tipp = 'Eine Store-App verursacht Last. Oft hilft: Einstellungen > System > Benachrichtigungen > "Tipps und Vorschläge" ausschalten.' }
    StartSuche = @{ Kind = 'Shell';   Label = 'Startmenü-Suche'; Tipp = 'Kurzzeitig normal. Dauerhaft hoch: PC neu starten.' }
    Com        = @{ Kind = 'Shell';   Label = 'COM-Surrogat (z. B. Vorschaubilder)'; Tipp = 'Erzeugt u. a. Vorschaubilder für Fotos und Videos. Bei großen Bilderordnern zeitweise normal.' }
    Miner      = @{ Kind = 'Miner';   Label = 'Krypto-Miner'; Tipp = 'Dieses Programm schürft Kryptowährung und lastet den PC voll aus. Wenn nicht bewusst installiert, ist das Schadsoftware: Windows-Sicherheit > Viren- und Bedrohungsschutz > Scanoptionen > "Microsoft Defender Offline-Scan" starten und danach Kennwörter ändern.' }
}

# Prozessname (ohne .exe) -> Eintrag in $ProcDefs
$ProcMap = @{
    'msmpeng' = 'Defender'; 'mpdefendercoreservice' = 'Defender'; 'nissrv' = 'Defender'; 'mssense' = 'Defender'
    'searchindexer' = 'Suche'; 'searchprotocolhost' = 'Suche'; 'searchfilterhost' = 'Suche'
    'tiworker' = 'Update'; 'trustedinstaller' = 'Update'; 'mousocoreworker' = 'Update'; 'usoclient' = 'Update'; 'wuauclt' = 'Update'
    'sihclient' = 'Update'; 'setuphost' = 'Update'; 'windows10upgraderapp' = 'Update'; 'dismhost' = 'Update'
    'officeclicktorun' = 'OfficeUpd'; 'officec2rclient' = 'OfficeUpd'
    'googleupdate' = 'Updater'; 'updater' = 'Updater'; 'microsoftedgeupdate' = 'Updater'; 'adobearm' = 'Updater'
    'compattelrunner' = 'Wartung'; 'devicecensus' = 'Wartung'; 'mrt' = 'Wartung'
    'onedrive' = 'OneDrive'
    'chrome' = 'Chrome'; 'msedge' = 'Edge'; 'firefox' = 'Firefox'; 'opera' = 'Browser'; 'brave' = 'Browser'; 'vivaldi' = 'Browser'
    'ms-teams' = 'Teams'; 'teams' = 'Teams'; 'outlook' = 'Outlook'; 'olk' = 'Outlook'
    'dwm' = 'Dwm'; 'system' = 'System'; 'memory compression' = 'MemComp'; 'wmiprvse' = 'Wmi'; 'explorer' = 'Explorer'
    'audiodg' = 'Audio'; 'spoolsv' = 'Spooler'; 'vmmem' = 'Vm'; 'vmmemwsl' = 'Vm'; 'vmwp' = 'Vm'; 'com.docker.backend' = 'Vm'
    'mcshield' = 'FremdAV'; 'mfemms' = 'FremdAV'; 'mfevtps' = 'FremdAV'; 'modulecoreservice' = 'FremdAV'; 'mcapexe' = 'FremdAV'; 'mmsshost' = 'FremdAV'
    'nortonsecurity' = 'FremdAV'; 'ns' = 'FremdAV'; 'norton360' = 'FremdAV'; 'avastsvc' = 'FremdAV'; 'avastui' = 'FremdAV'; 'avgsvc' = 'FremdAV'
    'avgui' = 'FremdAV'; 'avp' = 'FremdAV'; 'avpui' = 'FremdAV'; 'bdservicehost' = 'FremdAV'; 'bdagent' = 'FremdAV'; 'vsserv' = 'FremdAV'
    'ekrn' = 'FremdAV'; 'egui' = 'FremdAV'; 'avguard' = 'FremdAV'; 'totalav' = 'FremdAV'; 'mbamservice' = 'FremdAV'
    'runtimebroker' = 'Runtime'; 'searchhost' = 'StartSuche'; 'searchapp' = 'StartSuche'; 'searchui' = 'StartSuche'
    'dllhost' = 'Com'
}
$MinerPattern = 'xmrig|xmr-stak|nicehash|ethminer|lolminer|nbminer|phoenixminer|t-rex|gminer|cpuminer|minerd'

# Dienste in svchost-Prozessen
$SvcDefs = @{
    'SysMain'          = 'SysMain (Superfetch) lädt häufig genutzte Programme vorab in den RAM – auf einer HDD kann das dauerhaft Datenträgerlast erzeugen.'
    'wuauserv'         = 'Windows Update lädt oder installiert gerade. Vorübergehend – danach neu starten.'
    'UsoSvc'           = 'Der Update-Orchestrator steuert Windows Update. Vorübergehend.'
    'DoSvc'            = 'Die Übermittlungsoptimierung lädt Updates. Begrenzbar unter Einstellungen > Windows Update > Erweiterte Optionen > Übermittlungsoptimierung.'
    'BITS'             = 'Der Hintergrundübertragungsdienst lädt Updates herunter. Vorübergehend.'
    'TrustedInstaller' = 'Der Windows-Modulinstaller installiert Updates. Vorübergehend.'
    'DiagTrack'        = 'Diagnosedaten (Telemetrie). Meist nur kurzzeitig.'
    'Winmgmt'          = 'WMI-Dienst – wird teilweise von dieser Messung selbst belastet.'
    'DPS'              = 'Diagnoserichtliniendienst. Meist nur kurzzeitig.'
    'EventLog'         = 'Ereignisprotokoll – hohe Last, wenn ein Treiber oder Programm das Protokoll mit Meldungen flutet (siehe Stabilität).'
    'Dnscache'         = 'DNS-Client – hohe Last kommt oft von einem Programm mit sehr vielen Verbindungen.'
    'Audiosrv'         = 'Windows-Audio – Audioverbesserungen ausschalten und Audiotreiber aktualisieren.'
    'WSearch'          = 'Die Windows-Suche baut den Index auf.'
}

# Unnötige oder unerwünschte Software (Anzeigename in "Installierte Apps")
$PupPatterns = @(
    @{ Art = 'Browser-Zusatz';          Muster = 'McAfee\s?WebAdvisor|Norton\s?Safe\s?Web|Avast\s?Secure\s?Browser|AVG\s?Secure\s?Browser|CCleaner\s?Browser|Wave\s?Browser|OneLaunch|Shift\s?Browser' }
    @{ Art = 'Treiber-Updater';         Muster = 'Driver\s?Booster|Driver\s?Easy|DriverPack|Driver\s?Support|DriverMax|Driver\s?Updater|Driver\s?Genius|Driver\s?Reviver|Driver\s?Talent|Smart\s?Driver' }
    @{ Art = 'Tuning-/Reinigungs-Tool'; Muster = 'Advanced\s?SystemCare|IObit|Glary|Wise\s?Care|PC\s?Cleaner|PC\s?Optimizer|PC\s?Accelerate|Reimage|Restoro|Fortect|Outbyte|Auslogics|Advanced\s?System\s?Optimizer|Systweak|Smart\s?PC\s?Care|Slim\s?Cleaner|Slimware|CleanMyPC|AVG\s?TuneUp|Avast\s?Cleanup|WinOptimizer|Registry\s?(Cleaner|Mechanic|Repair)|CCleaner|Razer\s?Cortex|PC\s?Booster' }
    @{ Art = 'Adware / unerwünscht';    Muster = 'Segurazo|SAntivirus|ByteFence|Web\s?Companion|PC\s?App\s?Store|Search\s?Protect|Conduit|Babylon|Ask\s?Toolbar|Mindspark|Wajam|Yontoo|Clario|PDFix|Easy\s?PDF\s?Combine|Manuals?\s?Library|Hola\s?VPN' }
)
#endregion

#region Darstellung in der Konsole (Neon-Design) ----------------------------------------------
$script:Esc       = [char]27
$script:IsConsole = $true
try { $script:IsConsole = -not [Console]::IsOutputRedirected } catch { $script:IsConsole = $false }
$script:UseAnsi = $false
try { $script:UseAnsi = [bool]$Host.UI.SupportsVirtualTerminal -and $script:IsConsole } catch { }
if ($script:UseAnsi) { try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch { } }

# Farben als RGB (für Terminals mit Farbunterstützung) und Ersatzfarben für ältere Konsolen
$Palette = @{
    Neon = @(255, 31, 69);  Glow = @(110, 0, 20);  Text = @(230, 230, 236); Dim  = @(112, 112, 124)
    Good = @(40, 255, 120); Mid  = @(255, 196, 0); Bad  = @(255, 47, 79);   Info = @(120, 150, 185)
}
$Fallback        = @{ Neon = 'Red'; Glow = 'DarkRed'; Text = 'White'; Dim = 'DarkGray'; Good = 'Green'; Mid = 'Yellow'; Bad = 'Red'; Info = 'Gray' }
$StatusColor     = @{ CRIT = 'Bad'; WARN = 'Mid'; INFO = 'Info'; OK = 'Good'; SKIP = 'Dim' }
$StatusRank      = @{ SKIP = 0; OK = 1; INFO = 2; WARN = 3; CRIT = 4 }
$StatusText      = @{ CRIT = 'KRITISCH'; WARN = 'WARNUNG'; INFO = 'HINWEIS'; OK = 'OK'; SKIP = 'N/A' }
$StatusTextHtml  = @{ CRIT = 'KRITISCH'; WARN = 'WARNUNG'; INFO = 'HINWEIS'; OK = 'OK'; SKIP = 'NICHT GEPRÜFT' }
$HealthColor     = @{ Gut = 'Good'; Mittel = 'Mid'; Schlecht = 'Bad' }

function Write-C {
    param([string]$Text, [string]$Color = 'Text', [switch]$NoNewline)
    if ($script:UseAnsi) {
        $c = $Palette[$Color]
        Write-Host ('{0}[38;2;{1};{2};{3}m{4}{0}[0m' -f $script:Esc, $c[0], $c[1], $c[2], $Text) -NoNewline:$NoNewline
    } else {
        Write-Host $Text -ForegroundColor $Fallback[$Color] -NoNewline:$NoNewline
    }
}

function Get-ConsoleWidth {
    try { return [Math]::Max(60, [Math]::Min(140, $Host.UI.RawUI.WindowSize.Width - 1)) } catch { return 100 }
}

function Write-Wrapped {
    param([string]$Text, [string]$Color = 'Text', [int]$Indent = 4)
    $max  = (Get-ConsoleWidth) - $Indent
    $line = ''
    foreach ($word in ($Text -split '\s+')) {
        if ($line.Length -gt 0 -and ($line.Length + 1 + $word.Length) -gt $max) {
            Write-C ((' ' * $Indent) + $line) $Color
            $line = $word
        } elseif ($line.Length -gt 0) {
            $line = $line + ' ' + $word
        } else {
            $line = $word
        }
    }
    if ($line) { Write-C ((' ' * $Indent) + $line) $Color }
}

function Write-Step {
    param([string]$Title, [string]$Kategorie)
    $script:StepNo++
    $script:Kategorie = $Kategorie
    Write-Host ''
    Write-C ('  [{0}/{1}] ' -f $script:StepNo, $script:StepTotal) 'Neon' -NoNewline
    Write-C $Title.ToUpper() 'Text'
}

function Show-Banner {
    if ($script:IsConsole) { try { $Host.UI.RawUI.BackgroundColor = 'Black'; Clear-Host } catch { } }
    $art = @(
        ' ██████╗██╗     ██╗███████╗███╗   ██╗████████╗'
        '██╔════╝██║     ██║██╔════╝████╗  ██║╚══██╔══╝'
        '██║     ██║     ██║█████╗  ██╔██╗ ██║   ██║   '
        '██║     ██║     ██║██╔══╝  ██║╚██╗██║   ██║   '
        '╚██████╗███████╗██║███████╗██║ ╚████║   ██║   '
        ' ╚═════╝╚══════╝╚═╝╚══════╝╚═╝  ╚═══╝   ╚═╝   '
    )
    Write-Host ''
    foreach ($line in $art) { Write-C ('  ' + $line) 'Neon' }
    Write-C '  C H E C K E R' 'Text' -NoNewline
    Write-C '   by VER-IT' 'Neon'
    Write-C ('  v{0}  ·  {1}' -f $ScriptVersion, $BrandAuthor) 'Dim'
    Write-C ('  ' + ('─' * 46)) 'Glow'
}
#endregion

#region Hilfsfunktionen -----------------------------------------------------------------------
$script:Results   = New-Object System.Collections.Generic.List[object]
$script:Kategorie = 'Allgemein'
$script:Quiet     = $false
$script:StepNo    = 0
$script:StepTotal = 10
$script:Live      = $null
$script:Groups    = @()
$script:AutostartItems = @()
$script:CompanyCache   = @{}

function Test-ShowResult {
    param($R)
    return ($Detailliert -or $R.Status -eq 'WARN' -or $R.Status -eq 'CRIT' -or ($R.Status -eq 'INFO' -and $R.Gewicht -ge 30))
}

function Write-Result {
    param($R)
    Write-C ('    {0,-8} ' -f $StatusText[$R.Status]) $StatusColor[$R.Status] -NoNewline
    Write-C $R.Pruefung 'Text' -NoNewline
    if ($R.Detail) { Write-C (': ' + $R.Detail) 'Dim' } else { Write-Host '' }
    if ($R.Empfehlung -and $R.Status -in 'WARN', 'CRIT', 'INFO') { Write-Wrapped ('» ' + $R.Empfehlung) 'Info' 13 }
}

function Add-Result {
    param(
        [ValidateSet('OK', 'INFO', 'WARN', 'CRIT', 'SKIP')][string]$Status,
        [string]$Pruefung,
        [string]$Detail = '',
        [string]$Empfehlung = '',
        [int]$Gewicht = 0,
        [string]$Ursache = '',
        [string]$Kategorie = $script:Kategorie
    )
    # Gewicht = wie stark der Punkt die Langsamkeit erklärt (0–100). Ab 30 erscheint er bei den Ursachen.
    $r = [pscustomobject]@{
        Kategorie  = $Kategorie
        Pruefung   = $Pruefung
        Status     = $Status
        Detail     = $Detail
        Empfehlung = $Empfehlung
        Gewicht    = $Gewicht
        Ursache    = $(if ($Ursache) { $Ursache } else { $Pruefung })
    }
    $script:Results.Add($r)
    if (-not $script:Quiet -and (Test-ShowResult $r)) { Write-Result $r }
}

function Invoke-Check {
    param([string]$Name, [scriptblock]$Block)
    try { & $Block }
    catch { Add-Result -Status SKIP -Pruefung $Name -Detail ('Nicht prüfbar: ' + $_.Exception.Message) }
}

function Get-Cim {
    param([string]$Class, [string]$Filter, [string]$Namespace = 'root/cimv2', [string[]]$Property)
    $p = @{ ClassName = $Class; Namespace = $Namespace; ErrorAction = 'Stop' }
    if ($Filter)   { $p.Filter = $Filter }
    if ($Property) { $p.Property = $Property }
    # Bei Fehler bewusst keine Ausgabe (nicht $null), damit @(Get-Cim ...) leer bleibt
    try { return Get-CimInstance @p } catch { return }
}

function Get-Events {
    param([hashtable]$Filter, [int]$Max = 500)
    try { return @(Get-WinEvent -FilterHashtable $Filter -MaxEvents $Max -ErrorAction Stop) } catch { return @() }
}

function Get-EventData {
    param($Ev)
    $h = @{}
    try {
        $x = [xml]$Ev.ToXml()
        foreach ($d in $x.Event.EventData.Data) { $h[[string]$d.Name] = [string]$d.'#text' }
    } catch { }
    return $h
}

function Format-Bytes {
    param([double]$Bytes)
    if ($Bytes -ge 1TB) { return '{0:N1} TB' -f ($Bytes / 1TB) }
    if ($Bytes -ge 1GB) { return '{0:N1} GB' -f ($Bytes / 1GB) }
    if ($Bytes -ge 1MB) { return '{0:N0} MB' -f ($Bytes / 1MB) }
    return '{0:N0} KB' -f ($Bytes / 1KB)
}

function Get-Short {
    param([string]$Text, [int]$Max = 80)
    if (-not $Text) { return '' }
    if ($Text.Length -le $Max) { return $Text }
    return $Text.Substring(0, $Max - 3) + '...'
}

function Get-Level {
    param([double]$Value, [double]$Warn, [double]$Crit)
    if ($Value -ge $Crit) { return 'CRIT' }
    if ($Value -ge $Warn) { return 'WARN' }
    return 'OK'
}

function Get-Worse {
    param([string]$A, [string]$B)
    if ($StatusRank[$A] -ge $StatusRank[$B]) { return $A } else { return $B }
}

function Get-LevelColor {
    param([double]$Value, [double]$Warn, [double]$Crit)
    switch (Get-Level $Value $Warn $Crit) { 'CRIT' { 'Bad' } 'WARN' { 'Mid' } default { 'Good' } }
}

function Get-FolderSize {
    # Zählt Dateigrößen mit Zeitlimit (große Temp-Ordner auf HDDs können sonst Minuten dauern)
    param([string]$Path, [int]$MaxSeconds = 8)
    if (-not $Path -or -not (Test-Path -LiteralPath $Path)) { return $null }
    $sum = [long]0; $partial = $false
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $stack = New-Object System.Collections.Generic.Stack[string]
    $stack.Push($Path)
    while ($stack.Count -gt 0) {
        if ($sw.Elapsed.TotalSeconds -gt $MaxSeconds) { $partial = $true; break }
        $dir = $stack.Pop()
        try {
            $di = New-Object IO.DirectoryInfo $dir
            foreach ($f in $di.GetFiles()) { $sum += $f.Length }
            foreach ($d in $di.GetDirectories()) {
                if (-not ($d.Attributes -band [IO.FileAttributes]::ReparsePoint)) { $stack.Push($d.FullName) }
            }
        } catch { }
    }
    return [pscustomobject]@{ Bytes = $sum; Partial = $partial }
}

function Get-ExePath {
    param([string]$Command)
    if (-not $Command) { return $null }
    $c = [Environment]::ExpandEnvironmentVariables($Command.Trim())
    $p = $null
    if ($c -match '^"([^"]+)"') { $p = $Matches[1] }
    elseif ($c -match '^(.+?\.(exe|com|bat|cmd))(\s|$)') { $p = $Matches[1] }
    else { $p = ($c -split '\s+')[0] }
    try { if ($p -and (Test-Path -LiteralPath $p -PathType Leaf -ErrorAction Stop)) { return $p } } catch { }
    return $null
}

function Get-FileCompany {
    param([string]$Path)
    if (-not $Path) { return '' }
    if ($script:CompanyCache.ContainsKey($Path)) { return $script:CompanyCache[$Path] }
    $c = ''
    try { $c = ([string](Get-Item -LiteralPath $Path -ErrorAction Stop).VersionInfo.CompanyName).Trim() } catch { }
    $script:CompanyCache[$Path] = $c
    return $c
}

function Get-ShortcutTarget {
    # Liest das Ziel einer Verknüpfung (ohne sie zu verändern)
    param([string]$Path)
    if ($Path -notlike '*.lnk') { return $Path }
    try {
        $sh  = New-Object -ComObject WScript.Shell
        $lnk = $sh.CreateShortcut($Path)
        return ('"{0}" {1}' -f $lnk.TargetPath, $lnk.Arguments).Trim()
    } catch { return $Path }
}

function Get-ApprovedMap {
    # "StartupApproved": erstes Byte gerade = aktiv, ungerade = im Task-Manager/Einstellungen deaktiviert
    param([string]$KeyPath)
    $map = @{}
    $k = Get-Item -LiteralPath $KeyPath -ErrorAction SilentlyContinue
    if ($k) {
        foreach ($vn in $k.GetValueNames()) {
            if (-not $vn) { continue }
            $v = $k.GetValue($vn)
            if ($v -is [byte[]] -and $v.Length -gt 0) { $map[$vn] = (($v[0] -band 1) -eq 0) }
        }
    }
    return $map
}

function Test-Approved {
    param([hashtable]$Map, [string]$Name)
    if ($Map.ContainsKey($Name)) { return $Map[$Name] }
    return $true
}

function Get-UserHives {
    # Alle geladenen Benutzerprofile (auch wenn das Skript unter einem anderen Admin-Konto läuft)
    $list = @()
    foreach ($k in @(Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue)) {
        if ($k.PSChildName -notmatch '^S-1-5-21-[\d-]+$') { continue }
        $sid  = $k.PSChildName
        $user = $sid
        try { $user = (New-Object Security.Principal.SecurityIdentifier $sid).Translate([Security.Principal.NTAccount]).Value } catch { }
        $profilePath = $null
        try { $profilePath = (Get-ItemProperty -LiteralPath "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$sid" -ErrorAction Stop).ProfileImagePath } catch { }
        $list += [pscustomobject]@{ Sid = $sid; User = $user; Root = "Registry::HKEY_USERS\$sid"; Profile = $profilePath }
    }
    return $list
}

function Get-AutostartItems {
    $items = New-Object System.Collections.Generic.List[object]
    $appr  = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved'
    $add = {
        param($Name, $Command, $Ort, $Aktiv, $Benutzer)
        $items.Add([pscustomobject]@{
            Name = $Name; Befehl = $Command; Ort = $Ort; Aktiv = [bool]$Aktiv; Benutzer = $Benutzer
            Hersteller = (Get-FileCompany (Get-ExePath $Command))
        })
    }

    # Für alle Benutzer
    $machine = @(
        @{ Run = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run';             Appr = "HKLM:\$appr\Run";   Ort = 'Registry (alle Benutzer)' }
        @{ Run = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'; Appr = "HKLM:\$appr\Run32"; Ort = 'Registry (alle Benutzer, 32-Bit)' }
    )
    foreach ($m in $machine) {
        $key = Get-Item -LiteralPath $m.Run -ErrorAction SilentlyContinue
        if (-not $key) { continue }
        $map = Get-ApprovedMap $m.Appr
        foreach ($vn in $key.GetValueNames()) {
            if (-not $vn) { continue }
            & $add $vn ([string]$key.GetValue($vn)) $m.Ort (Test-Approved $map $vn) 'Alle'
        }
    }
    $common = [Environment]::GetFolderPath('CommonStartup')
    if ($common) {
        $map = Get-ApprovedMap "HKLM:\$appr\StartupFolder"
        foreach ($f in @(Get-ChildItem -LiteralPath $common -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne 'desktop.ini' })) {
            & $add $f.BaseName (Get-ShortcutTarget $f.FullName) 'Autostart-Ordner (alle Benutzer)' (Test-Approved $map $f.Name) 'Alle'
        }
    }

    # Pro Benutzer
    foreach ($u in @(Get-UserHives)) {
        $key = Get-Item -LiteralPath "$($u.Root)\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" -ErrorAction SilentlyContinue
        if ($key) {
            $map = Get-ApprovedMap "$($u.Root)\$appr\Run"
            foreach ($vn in $key.GetValueNames()) {
                if ($vn) { & $add $vn ([string]$key.GetValue($vn)) 'Registry (Benutzer)' (Test-Approved $map $vn) $u.User }
            }
        }
        if ($u.Profile) {
            $folder = Join-Path $u.Profile 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup'
            $map = Get-ApprovedMap "$($u.Root)\$appr\StartupFolder"
            foreach ($f in @(Get-ChildItem -LiteralPath $folder -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne 'desktop.ini' })) {
                & $add $f.BaseName (Get-ShortcutTarget $f.FullName) 'Autostart-Ordner (Benutzer)' (Test-Approved $map $f.Name) $u.User
            }
        }
        # Store-Apps mit Autostart (z. B. neues Teams, Spotify). State: 2/4 = aktiv
        $appModel = "Registry::HKEY_USERS\$($u.Sid)_Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\SystemAppData"
        foreach ($pkg in @(Get-ChildItem -LiteralPath $appModel -ErrorAction SilentlyContinue)) {
            foreach ($task in @(Get-ChildItem -LiteralPath $pkg.PSPath -ErrorAction SilentlyContinue)) {
                $state = (Get-ItemProperty -LiteralPath $task.PSPath -Name State -ErrorAction SilentlyContinue).State
                if ($null -eq $state) { continue }
                & $add (($pkg.PSChildName -split '_')[0]) $pkg.PSChildName 'Store-App' ($state -in 2, 4) $u.User
            }
        }
    }
    return $items
}

function Get-InstalledApps {
    $roots = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'
    )
    foreach ($u in @(Get-UserHives)) { $roots += "$($u.Root)\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall" }
    $seen = @{}
    foreach ($r in $roots) {
        foreach ($k in @(Get-ChildItem -LiteralPath $r -ErrorAction SilentlyContinue)) {
            $p = Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction SilentlyContinue
            if (-not $p -or -not $p.DisplayName -or $p.SystemComponent -eq 1 -or $p.ParentKeyName) { continue }
            $n = ([string]$p.DisplayName).Trim()
            if ($seen.ContainsKey($n)) { continue }
            $seen[$n] = $true
            [pscustomobject]@{ Name = $n; Publisher = [string]$p.Publisher; Version = [string]$p.DisplayVersion }
        }
    }
}

function Test-Ping {
    param([string]$Target, [int]$Count = 5)
    $ping = New-Object System.Net.NetworkInformation.Ping
    $ok = New-Object System.Collections.Generic.List[double]
    for ($i = 0; $i -lt $Count; $i++) {
        try {
            $r = $ping.Send($Target, 1000)
            if ($r.Status -eq [System.Net.NetworkInformation.IPStatus]::Success) { $ok.Add([double]$r.RoundtripTime) }
        } catch { }
        Start-Sleep -Milliseconds 150
    }
    $avg = $null; $max = $null
    if ($ok.Count) { $m = $ok | Measure-Object -Average -Maximum; $avg = $m.Average; $max = $m.Maximum }
    return [pscustomobject]@{ Loss = [Math]::Round(($Count - $ok.Count) / $Count * 100); Avg = $avg; Max = $max }
}

function Get-SystemDiskInfo {
    try {
        $part = Get-Partition -DriveLetter ($env:SystemDrive.TrimEnd(':')) -ErrorAction Stop | Select-Object -First 1
        $pd = Get-PhysicalDisk -ErrorAction Stop | Where-Object { [string]$_.DeviceId -eq [string]$part.DiskNumber } | Select-Object -First 1
        if (-not $pd) { return $null }
        # Je nach Umgebung kommen die Werte als Text oder als Zahl
        $media = switch ([string]$pd.MediaType) { '0' { 'Unspecified' } '3' { 'HDD' } '4' { 'SSD' } '5' { 'SCM' } default { [string]$pd.MediaType } }
        $bus   = switch ([string]$pd.BusType) { '7' { 'USB' } '8' { 'RAID' } '10' { 'SAS' } '11' { 'SATA' } '17' { 'NVMe' } default { [string]$pd.BusType } }
        if ($media -eq 'Unspecified' -and $pd.SpindleSpeed -gt 0 -and $pd.SpindleSpeed -lt 30000) { $media = 'HDD' }
        return [pscustomobject]@{
            Number = [int]$part.DiskNumber; Name = [string]$pd.FriendlyName; Media = $media; Bus = $bus
            SizeGB = [Math]::Round($pd.Size / 1GB); Health = [string]$pd.HealthStatus
        }
    } catch { return $null }
}
#endregion

#region Live-Messung --------------------------------------------------------------------------
function Write-LiveLine {
    param([int]$Done, [int]$Total, [double]$Cpu, [double]$Ram, [double]$Disk)
    if (-not $script:IsConsole) { return }
    $w    = 16
    $fill = [int][Math]::Round($w * [Math]::Min(1, $Done / [Math]::Max(1, $Total)))
    Write-C ("`r    " + ('█' * $fill) + ('░' * ($w - $fill))) 'Neon' -NoNewline
    Write-C (' {0,3}/{1} s   ' -f $Done, $Total) 'Dim' -NoNewline
    Write-C 'CPU ' 'Dim' -NoNewline
    Write-C ('{0,3:N0} %   ' -f $Cpu) (Get-LevelColor $Cpu $Config.CpuWarn $Config.CpuCrit) -NoNewline
    Write-C 'RAM ' 'Dim' -NoNewline
    Write-C ('{0,3:N0} %   ' -f $Ram) (Get-LevelColor $Ram $Config.RamWarn $Config.RamCrit) -NoNewline
    Write-C 'Datenträger ' 'Dim' -NoNewline
    Write-C ('{0,3:N0} %  ' -f $Disk) (Get-LevelColor $Disk $Config.DiskBusyWarn $Config.DiskBusyCrit) -NoNewline
}

function Get-GroupKey {
    param([string]$Name, [int]$Id)
    # Gleiche Programme zusammenfassen (z. B. 30× chrome), svchost aber je Prozess (wegen der Dienste)
    if ($Name -eq 'svchost') { return "svchost#$Id" }
    return $Name.ToLowerInvariant()
}

function Invoke-LiveMeasurement {
    # Misst über sprachunabhängige WMI-Leistungsklassen (funktioniert auch auf deutschem Windows)
    param([int]$Duration, [int]$Interval, [int]$SysDiskNumber = -1)
    $cores   = [Environment]::ProcessorCount
    $samples = New-Object System.Collections.Generic.List[object]
    $procs   = @{}
    $peaks   = @{}
    $prev    = $null
    $first   = $null
    $last    = $null
    $idx     = 0
    $failed  = $false
    $sysInst = $null
    $useProp = $true
    $procProps = @('Name', 'IDProcess', 'PercentProcessorTime', 'IODataBytesPersec', 'WorkingSetPrivate', 'Timestamp_Sys100NS')
    $sw = [Diagnostics.Stopwatch]::StartNew()

    while ($true) {
        $tick = $sw.Elapsed.TotalSeconds
        $cpuTotal = $null; $ramPct = 0.0; $busy = 0.0
        try {
            $pRaw = $null
            if ($useProp) {
                try { $pRaw = @(Get-CimInstance -ClassName Win32_PerfRawData_PerfProc_Process -Property $procProps -ErrorAction Stop) } catch { $useProp = $false }
            }
            if (-not $useProp) { $pRaw = @(Get-CimInstance -ClassName Win32_PerfRawData_PerfProc_Process -ErrorAction Stop) }
            $mRaw  = Get-CimInstance -ClassName Win32_PerfRawData_PerfOS_Memory -ErrorAction Stop
            $osNow = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
        } catch { $failed = $true; break }
        if ($pRaw.Count -lt 2) { $failed = $true; break }
        $dRaw = @(Get-CimInstance -ClassName Win32_PerfRawData_PerfDisk_PhysicalDisk -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne '_Total' })
        $dFmt = @(Get-CimInstance -ClassName Win32_PerfFormattedData_PerfDisk_PhysicalDisk -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne '_Total' })
        $fq   = Get-CimInstance -ClassName Win32_PerfFormattedData_Counters_ProcessorInformation -Filter "Name='_Total'" -ErrorAction SilentlyContinue
        $idx++

        if (-not $sysInst -and $dRaw.Count) {
            $names   = @($dRaw | ForEach-Object { [string]$_.Name })
            $sysInst = $names | Where-Object { $_ -match "^$SysDiskNumber(\s|$)" } | Select-Object -First 1
            if (-not $sysInst) { $sysInst = $names | Where-Object { $_ -match [regex]::Escape($env:SystemDrive) } | Select-Object -First 1 }
            if (-not $sysInst) { $sysInst = $names[0] }
        }

        $ts  = [double]$pRaw[0].Timestamp_Sys100NS
        $cur = @{
            Ts = $ts; Proc = @{}; Disk = @{}
            Pages = [double]$mRaw.PagesPersec; PerfTime = [double]$mRaw.Timestamp_PerfTime; PerfFreq = [double]$mRaw.Frequency_PerfTime
        }
        foreach ($p in $pRaw) {
            if ($p.Name -eq '_Total') { continue }
            $name = ([string]$p.Name) -replace '#\d+$', ''
            $id   = [int]$p.IDProcess
            $key  = "$id|$name"
            $cpu  = [double]$p.PercentProcessorTime
            $io   = [double]$p.IODataBytesPersec
            $ws   = [double]$p.WorkingSetPrivate
            $cur.Proc[$key] = $cpu
            if ($procs.ContainsKey($key)) {
                $e = $procs[$key]; $e.LastCpu = $cpu; $e.LastIo = $io; $e.Ws = $ws; $e.Idx = $idx
            } else {
                $procs[$key] = @{ Id = $id; Name = $name; FirstCpu = $cpu; FirstIo = $io; LastCpu = $cpu; LastIo = $io; Ws = $ws; Idx = $idx }
            }
        }
        foreach ($d in $dRaw) {
            $cur.Disk[[string]$d.Name] = @{ Lat = [double]$d.AvgDisksecPerTransfer; Base = [double]$d.AvgDisksecPerTransfer_Base; Freq = [double]$d.Frequency_PerfTime }
        }
        if ($osNow.TotalVisibleMemorySize) { $ramPct = (1 - [double]$osNow.FreePhysicalMemory / [double]$osNow.TotalVisibleMemorySize) * 100 }
        $commitPct = if ($mRaw.CommitLimit) { [double]$mRaw.CommittedBytes / [double]$mRaw.CommitLimit * 100 } else { 0 }

        if ($prev) {
            $dt = $ts - $prev.Ts
            if ($dt -gt 0) {
                # CPU je Programm in diesem Intervall
                $groupNow = @{}
                $idle = 0.0
                foreach ($k in $cur.Proc.Keys) {
                    if (-not $prev.Proc.ContainsKey($k)) { continue }
                    $pct = ($cur.Proc[$k] - $prev.Proc[$k]) / $dt / $cores * 100
                    if ($pct -le 0) { continue }
                    $e = $procs[$k]
                    if ($e.Id -eq 0) { $idle += $pct; continue }
                    if ($e.Id -eq $PID) { continue }
                    $gk = Get-GroupKey $e.Name $e.Id
                    $groupNow[$gk] = [double]$groupNow[$gk] + $pct
                }
                foreach ($gk in $groupNow.Keys) { if ($groupNow[$gk] -gt [double]$peaks[$gk]) { $peaks[$gk] = $groupNow[$gk] } }
                $cpuTotal = [Math]::Max(0, [Math]::Min(100, 100 - $idle))

                # Auslagerung (Seiten/s)
                $pt = if ($cur.PerfFreq -gt 0) { ($cur.PerfTime - $prev.PerfTime) / $cur.PerfFreq } else { 0 }
                $pages = if ($pt -gt 0) { [Math]::Max(0, ($cur.Pages - $prev.Pages) / $pt) } else { 0 }

                # Datenträger: Antwortzeit (aus Rohdaten) und Aktivzeit (formatiert)
                $lat = 0.0
                if ($sysInst -and $cur.Disk.ContainsKey($sysInst) -and $prev.Disk.ContainsKey($sysInst)) {
                    $a = $cur.Disk[$sysInst]; $b = $prev.Disk[$sysInst]
                    $db = $a.Base - $b.Base
                    if ($db -gt 0 -and $a.Freq -gt 0) { $lat = [Math]::Max(0, (($a.Lat - $b.Lat) / $a.Freq) / $db * 1000) }
                }
                $queue = 0.0; $busyMax = 0.0
                foreach ($d in $dFmt) {
                    $bz = [Math]::Max(0, [Math]::Min(100, 100 - [double]$d.PercentIdleTime))
                    if ($bz -gt $busyMax) { $busyMax = $bz }
                    if ([string]$d.Name -eq $sysInst) { $busy = $bz; $queue = [double]$d.CurrentDiskQueueLength }
                }

                $freq = 0.0
                if ($fq) {
                    $freq = [double]$fq.PercentProcessorPerformance
                    if ($freq -le 0) { $freq = [double]$fq.PercentofMaximumFrequency }
                }
                $samples.Add([pscustomobject]@{
                    T = [Math]::Round($tick, 1); Cpu = $cpuTotal; Ram = $ramPct; Commit = $commitPct; Pages = $pages
                    DiskBusy = $busy; DiskBusyMax = $busyMax; DiskLat = $lat; Queue = $queue; Freq = $freq
                })
            }
        }
        if ($null -eq $first) { $first = $ts }
        $last = $ts
        $prev = $cur

        $done = [int][Math]::Min($Duration, [Math]::Floor($sw.Elapsed.TotalSeconds))
        $shownCpu = if ($null -ne $cpuTotal) { $cpuTotal } else { 0 }
        Write-LiveLine $done $Duration $shownCpu $ramPct $busy
        if ($sw.Elapsed.TotalSeconds -ge $Duration -and $samples.Count -ge 1) { break }
        $rest = $Interval - ($sw.Elapsed.TotalSeconds - $tick)
        if ($rest -gt 0.05) { Start-Sleep -Milliseconds ([int]($rest * 1000)) }
    }
    if ($script:IsConsole) { Write-Host '' }

    return [pscustomobject]@{
        Failed = $failed; Samples = $samples; Procs = $procs; Peaks = $peaks; Cores = $cores
        Window = $(if ($null -ne $first -and $null -ne $last) { $last - $first } else { 0 }); LastIdx = $idx; Seconds = $sw.Elapsed.TotalSeconds
    }
}

function Get-ProcessGroups {
    param($M)
    $win = [double]$M.Window
    if ($win -le 0) { return @() }
    $groups = @{}
    foreach ($e in $M.Procs.Values) {
        if ($e.Id -eq 0 -or $e.Id -eq $PID) { continue }
        $gk = Get-GroupKey $e.Name $e.Id
        if (-not $groups.ContainsKey($gk)) {
            $groups[$gk] = [pscustomobject]@{
                Key = $gk; Name = $e.Name; Pids = (New-Object System.Collections.Generic.List[int]); Cpu = 0.0; Peak = 0.0; Ws = 0.0; IoMBs = 0.0
                Label = $e.Name; Beschreibung = ''; Tipp = ''; Kind = ''; Pfad = ''; Firma = ''; Signatur = ''; Dienste = ''; Gemeldet = $false
            }
        }
        $g = $groups[$gk]
        $g.Pids.Add([int]$e.Id)
        $g.Cpu   += [Math]::Max(0, ($e.LastCpu - $e.FirstCpu) / $win / $M.Cores * 100)
        $g.IoMBs += [Math]::Max(0, ($e.LastIo - $e.FirstIo) / ($win / 1e7) / 1MB)
        if ($e.Idx -eq $M.LastIdx) { $g.Ws += $e.Ws }
    }
    foreach ($g in $groups.Values) { $g.Peak = [Math]::Max([double]$M.Peaks[$g.Key], $g.Cpu) }
    return @($groups.Values)
}

function Complete-GroupInfo {
    # Ergänzt Pfad, Hersteller, Signatur, Dienste und eine verständliche Erklärung
    param($Groups)
    $paths = @{}
    foreach ($p in @(Get-Cim -Class Win32_Process -Property ProcessId, ExecutablePath)) {
        if ($p.ExecutablePath) { $paths[[int]$p.ProcessId] = [string]$p.ExecutablePath }
    }
    $svcByPid = @{}
    foreach ($sv in @(Get-Cim -Class Win32_Service -Filter "State='Running'")) {
        $k = [int]$sv.ProcessId
        if (-not $svcByPid.ContainsKey($k)) { $svcByPid[$k] = New-Object System.Collections.Generic.List[object] }
        $svcByPid[$k].Add($sv)
    }
    foreach ($g in $Groups) {
        foreach ($id in $g.Pids) { if ($paths.ContainsKey($id)) { $g.Pfad = $paths[$id]; break } }
        if ($g.Pfad) {
            try {
                $vi = (Get-Item -LiteralPath $g.Pfad -ErrorAction Stop).VersionInfo
                $g.Firma = ([string]$vi.CompanyName).Trim()
                $g.Beschreibung = ([string]$vi.FileDescription).Trim()
            } catch { }
        }
        $defKey = $ProcMap[[string]$g.Name]
        if (-not $defKey -and ($g.Name -match $MinerPattern -or $g.Pfad -match $MinerPattern)) { $defKey = 'Miner' }

        if ($g.Name -eq 'svchost') {
            $svcs = @()
            if ($svcByPid.ContainsKey([int]$g.Pids[0])) { $svcs = @($svcByPid[[int]$g.Pids[0]]) }
            $g.Dienste = ($svcs | ForEach-Object { $_.Name }) -join ', '
            if ($svcs.Count) {
                $g.Label = 'Windows-Dienst: ' + (($svcs | Select-Object -First 2 | ForEach-Object { $_.DisplayName }) -join ', ')
                if ($svcs.Count -gt 2) { $g.Label += ' u. a.' }
            } else { $g.Label = 'Windows-Diensthost (svchost)' }
            $tips = @(); $g.Kind = 'Dienst'
            foreach ($sv in $svcs) {
                $base = $sv.Name -replace '_[0-9a-fA-F]{4,}$', ''
                if ($SvcDefs.ContainsKey($base)) { $tips += $SvcDefs[$base] }
                if ($base -in 'wuauserv', 'UsoSvc', 'BITS', 'DoSvc') { $g.Kind = 'Update' }
                elseif ($base -eq 'Winmgmt' -and $g.Kind -ne 'Update') { $g.Kind = 'Messung' }
            }
            if ($tips) { $g.Tipp = ($tips | Select-Object -Unique) -join ' ' }
            else { $g.Tipp = 'Windows-Dienst. Kurzzeitige Last ist normal. Bleibt sie dauerhaft hoch: Windows Update ausführen, neu starten und erneut messen.' }
        } elseif ($defKey) {
            $d = $ProcDefs[$defKey]
            $g.Label = $d.Label; $g.Tipp = $d.Tipp; $g.Kind = $d.Kind
        } else {
            $g.Label = if ($g.Beschreibung) { $g.Beschreibung } else { $g.Name }
            $g.Tipp  = 'Wird das Programm gebraucht? Wenn nicht: beenden, unter Einstellungen > Apps > Autostart ausschalten oder deinstallieren. Wenn ja: aktualisieren.'
        }

        if ($g.Pfad -and $g.Name -ne 'svchost' -and $g.Pfad -notlike "$env:SystemRoot\*") {
            $sig = Get-AuthenticodeSignature -FilePath $g.Pfad -ErrorAction SilentlyContinue
            if ($sig) { $g.Signatur = if ($sig.Status -eq 'Valid') { 'signiert' } else { 'nicht signiert' } }
        }
    }
}

function Add-LiveResults {
    param($M)
    $script:Kategorie = 'Live-Messung'
    if ($M.Failed -or $M.Samples.Count -lt 1) {
        Add-Result -Status WARN -Pruefung 'Leistungsmessung' -Detail 'Die Windows-Leistungsindikatoren konnten nicht gelesen werden.' -Empfehlung 'Leistungsindikatoren sind vermutlich beschädigt: Eingabeaufforderung als Administrator öffnen, "lodctr /r" ausführen und das Skript erneut starten.'
        return
    }
    $s = $M.Samples
    $stat = {
        param($Prop, $List)
        $m = $List | Measure-Object -Property $Prop -Average -Maximum
        @{ Avg = [double]$m.Average; Max = [double]$m.Maximum }
    }
    $cpu  = & $stat 'Cpu' $s
    $ram  = & $stat 'Ram' $s
    $com  = & $stat 'Commit' $s
    $pg   = & $stat 'Pages' $s
    $busy = & $stat 'DiskBusy' $s
    $q    = & $stat 'Queue' $s
    $latS = @($s | Where-Object { $_.DiskLat -gt 0 })
    $lat  = if ($latS.Count) { & $stat 'DiskLat' $latS } else { @{ Avg = 0.0; Max = 0.0 } }

    $script:Live = [pscustomobject]@{
        CpuAvg = $cpu.Avg; CpuMax = $cpu.Max; RamAvg = $ram.Avg; RamMax = $ram.Max; CommitMax = $com.Max; PagesAvg = $pg.Avg
        BusyAvg = $busy.Avg; BusyMax = $busy.Max; LatAvg = $lat.Avg; LatMax = $lat.Max; QueueAvg = $q.Avg
        Samples = $s; Seconds = $M.Seconds; Cores = $M.Cores
    }

    # Verbraucher zusammenfassen und die wichtigsten erklären
    $groups = @(Get-ProcessGroups $M)
    $top  = @()
    $top += @($groups | Sort-Object Cpu -Descending | Select-Object -First $Config.TopN)
    $top += @($groups | Sort-Object Ws -Descending | Select-Object -First $Config.TopN)
    $top += @($groups | Sort-Object IoMBs -Descending | Select-Object -First 5)
    Complete-GroupInfo @($top | Sort-Object Key -Unique)
    $script:Groups = $groups

    $ramTotal = [double]$script:CS.TotalPhysicalMemory
    if ($ramTotal -le 0) { $ramTotal = 1 }
    $culprits = New-Object System.Collections.Generic.List[object]

    foreach ($g in @($groups | Sort-Object Cpu -Descending | Select-Object -First 5)) {
        $relevant = ($g.Cpu -ge 15) -or ($g.Cpu -ge 8 -and $cpu.Avg -ge $Config.CpuWarn) -or ($g.Kind -eq 'Miner' -and $g.Cpu -ge 1)
        if (-not $relevant) { continue }
        if ($g.Kind -eq 'Messung' -and $g.Cpu -lt 20) { continue }
        $status = 'WARN'
        $gew = if ($g.Cpu -ge 25) { 80 } elseif ($g.Cpu -ge 15) { 65 } else { 45 }
        switch ($g.Kind) {
            'Miner'   { $status = 'CRIT'; $gew = 98 }
            'Update'  { $status = 'INFO'; $gew = [Math]::Min($gew, 55) }
            'AV-MS'   { $status = 'INFO'; $gew = [Math]::Min($gew, 55) }
            'Index'   { $gew = [Math]::Min($gew, 55) }
            'Wartung' { $status = 'INFO'; $gew = 35 }
        }
        $g.Gemeldet = $true
        $culprits.Add(@{ G = $g; Status = $status; Gewicht = $gew; Was = 'CPU'; Ursache = ('{0} verbraucht Ø {1:N0} % CPU' -f $g.Label, $g.Cpu) })
    }
    if ($ram.Avg -ge $Config.RamWarn) {
        foreach ($g in @($groups | Sort-Object Ws -Descending | Select-Object -First 3)) {
            if ($g.Gemeldet -or $g.Ws -lt 0.15 * $ramTotal) { continue }
            $g.Gemeldet = $true
            $culprits.Add(@{ G = $g; Status = 'WARN'; Gewicht = 40; Was = 'RAM'; Ursache = ('{0} belegt {1} Arbeitsspeicher' -f $g.Label, (Format-Bytes $g.Ws)) })
        }
    }
    if ($busy.Avg -ge $Config.DiskBusyWarn) {
        foreach ($g in @($groups | Sort-Object IoMBs -Descending | Select-Object -First 2)) {
            if ($g.Gemeldet -or $g.IoMBs -lt 1) { continue }
            $g.Gemeldet = $true
            $culprits.Add(@{ G = $g; Status = 'WARN'; Gewicht = 50; Was = 'Disk'; Ursache = ('{0} beschäftigt den Datenträger (Ø {1:N1} MB/s)' -f $g.Label, $g.IoMBs) })
        }
    }
    $hasCpuCulprit = @($culprits | Where-Object { $_.Was -eq 'CPU' -and $_.Gewicht -ge 45 }).Count -gt 0

    # Prozessor
    $st  = Get-Level $cpu.Avg $Config.CpuWarn $Config.CpuCrit
    $gew = 0
    if (-not $hasCpuCulprit) { $gew = switch ($st) { 'CRIT' { 75 } 'WARN' { 50 } default { 0 } } }
    $emp = ''
    if ($st -ne 'OK') {
        $emp = 'Verursacher siehe unten.'
        if ($M.Cores -le 2) { $emp += ' Nur {0} Prozessor-Threads – für Windows 10/11 mit Browser sehr knapp.' -f $M.Cores }
    }
    Add-Result -Status $st -Pruefung 'Prozessor-Auslastung' -Detail ('Ø {0:N0} %, Spitze {1:N0} % ({2} Threads)' -f $cpu.Avg, $cpu.Max, $M.Cores) -Empfehlung $emp -Gewicht $gew -Ursache ('Prozessor dauerhaft ausgelastet (Ø {0:N0} %), verteilt auf mehrere Programme' -f $cpu.Avg)

    # Arbeitsspeicher
    $st = Get-Level $ram.Avg $Config.RamWarn $Config.RamCrit
    if ($com.Max -ge $Config.CommitWarn) { $st = Get-Worse $st 'WARN' }
    $paging = ($pg.Avg -ge $Config.PagingWarn) -and ($ram.Avg -ge $Config.RamWarn)
    $gew = switch ($st) { 'CRIT' { 85 } 'WARN' { 55 } default { 0 } }
    $emp = ''
    if ($st -ne 'OK') {
        if ($script:RamInstalledGB -lt $Config.RamMinWarnGB) {
            $emp = 'Nur {0:N0} GB RAM verbaut – auf mindestens 8 GB, besser 16 GB aufrüsten. Bis dahin weniger Programme und Browser-Tabs gleichzeitig offen lassen.' -f $script:RamInstalledGB
        } else {
            $emp = 'Größte Speicherfresser (siehe Verursacher und Top-Liste) schließen oder aus dem Autostart nehmen.'
        }
    }
    $urs = 'Arbeitsspeicher fast voll (Ø {0:N0} % von {1:N1} GB)' -f $ram.Avg, ($ramTotal / 1GB)
    if ($paging) { $urs += ' – Windows lagert auf den Datenträger aus' }
    Add-Result -Status $st -Pruefung 'Arbeitsspeicher-Auslastung' -Detail ('Ø {0:N0} %, Spitze {1:N0} % von {2:N1} GB · Zugesichert max. {3:N0} % · Auslagerung Ø {4:N0} Seiten/s' -f $ram.Avg, $ram.Max, ($ramTotal / 1GB), $com.Max, $pg.Avg) -Empfehlung $emp -Gewicht $gew -Ursache $urs

    # Datenträger
    $isHdd = [bool]($script:SysDisk -and $script:SysDisk.Media -eq 'HDD')
    $st  = Get-Worse (Get-Level $busy.Avg $Config.DiskBusyWarn $Config.DiskBusyCrit) (Get-Level $lat.Avg $Config.DiskLatWarn $Config.DiskLatCrit)
    $gew = switch ($st) { 'CRIT' { 85 } 'WARN' { 60 } default { 0 } }
    $emp = ''
    if ($st -ne 'OK') {
        if ($isHdd) { $emp = 'Typisch für eine klassische Festplatte (HDD): Eine SSD beseitigt das dauerhaft. Bis dahin die Verursacher unten prüfen.' }
        else { $emp = 'Verursacher unten prüfen. Bleibt die Antwortzeit hoch: Datenträger-Zustand (Hardware) und SSD-Firmware prüfen.' }
    }
    Add-Result -Status $st -Pruefung 'Datenträger-Auslastung' -Detail ('Systemlaufwerk Ø {0:N0} % aktiv, Spitze {1:N0} % · Antwortzeit Ø {2:N0} ms, Spitze {3:N0} ms · Warteschlange Ø {4:N1}' -f $busy.Avg, $busy.Max, $lat.Avg, $lat.Max, $q.Avg) -Empfehlung $emp -Gewicht $gew -Ursache ('Datenträger am Limit (Ø {0:N0} % aktiv, Ø {1:N0} ms Antwortzeit)' -f $busy.Avg, $lat.Avg)

    # Drosselung des Prozessors unter Last
    $loaded = @($s | Where-Object { $_.Freq -gt 0 -and $_.Cpu -ge 40 })
    if ($loaded.Count -ge 3) {
        $f = ($loaded | Measure-Object -Property Freq -Average).Average
        if ($f -lt $Config.ThrottleWarn) {
            Add-Result -Status WARN -Pruefung 'Prozessorleistung unter Last' -Detail ('Unter Last nur Ø {0:N0} % der Nennleistung' -f $f) -Empfehlung 'Hinweis auf Drosselung durch Hitze oder Energiesparen: Lüfter und Lüftungsschlitze von Staub befreien, Energiesparplan und Energiemodus prüfen (siehe Energie), Notebook am Netzteil betreiben.' -Gewicht 65 -Ursache ('Prozessor wird gedrosselt (unter Last nur Ø {0:N0} % Leistung)' -f $f)
        } else {
            Add-Result -Status OK -Pruefung 'Prozessorleistung unter Last' -Detail ('Ø {0:N0} % der Nennleistung (über 100 % = Turbo)' -f $f)
        }
    }

    # Einzelne Verursacher
    $script:Kategorie = 'Verursacher'
    foreach ($c in $culprits) {
        $g = $c.G
        $detail = 'Ø {0:N1} % CPU, Spitze {1:N0} % · {2} RAM · {3:N1} MB/s E/A · {4} Prozess(e)' -f $g.Cpu, $g.Peak, (Format-Bytes $g.Ws), $g.IoMBs, $g.Pids.Count
        if ($g.Dienste) { $detail += ' · Dienste: ' + $g.Dienste }
        elseif ($g.Pfad) { $detail += ' · ' + $g.Pfad }
        $tipp = $g.Tipp
        if ($g.Signatur -eq 'nicht signiert' -and $g.Pfad -match '^[A-Z]:\\Users\\|\\Temp\\|^[A-Z]:\\ProgramData\\') {
            $tipp += ' Achtung: Die Datei ist nicht signiert und liegt in einem Benutzerordner – auf Schadsoftware prüfen (Rechtsklick > Mit Microsoft Defender überprüfen).'
        }
        Add-Result -Status $c.Status -Pruefung $g.Label -Detail $detail -Empfehlung $tipp -Gewicht $c.Gewicht -Ursache $c.Ursache
    }
    if (-not $culprits.Count) {
        Add-Result -Status OK -Pruefung 'Einzelne Verursacher' -Detail 'Kein einzelnes Programm sticht während der Messung heraus.'
    }
}

function Show-LiveSummary {
    $L = $script:Live
    if (-not $L) { return }
    Write-Host ''
    Write-C '    Ø CPU ' 'Dim' -NoNewline
    Write-C ('{0:N0} %' -f $L.CpuAvg) (Get-LevelColor $L.CpuAvg $Config.CpuWarn $Config.CpuCrit) -NoNewline
    Write-C '   ·   RAM ' 'Dim' -NoNewline
    Write-C ('{0:N0} %' -f $L.RamAvg) (Get-LevelColor $L.RamAvg $Config.RamWarn $Config.RamCrit) -NoNewline
    Write-C '   ·   Datenträger ' 'Dim' -NoNewline
    Write-C ('{0:N0} % aktiv, {1:N0} ms' -f $L.BusyAvg, $L.LatAvg) (Get-LevelColor $L.BusyAvg $Config.DiskBusyWarn $Config.DiskBusyCrit)
    Write-Host ''

    Write-C '    TOP CPU' 'Neon'
    $topC = @($script:Groups | Where-Object { $_.Cpu -ge 0.5 } | Sort-Object Cpu -Descending | Select-Object -First 5)
    if (-not $topC.Count) { Write-C '      keine nennenswerte Last' 'Dim' }
    foreach ($g in $topC) {
        Write-C ('    {0,6:N1} %  ' -f $g.Cpu) (Get-LevelColor $g.Cpu 15 30) -NoNewline
        Write-C (Get-Short $g.Label 50) 'Text' -NoNewline
        Write-C ('  ({0}, {1}x)' -f $g.Name, $g.Pids.Count) 'Dim'
    }
    Write-C '    TOP ARBEITSSPEICHER' 'Neon'
    foreach ($g in @($script:Groups | Sort-Object Ws -Descending | Select-Object -First 5)) {
        Write-C ('    {0,8}  ' -f (Format-Bytes $g.Ws)) 'Info' -NoNewline
        Write-C (Get-Short $g.Label 50) 'Text' -NoNewline
        Write-C ('  ({0}, {1}x)' -f $g.Name, $g.Pids.Count) 'Dim'
    }
}
#endregion

#region HTML-Bericht --------------------------------------------------------------------------
function HtmlEnc {
    param([object]$Text)
    return [System.Net.WebUtility]::HtmlEncode([string]$Text)
}

function Get-CssLevel {
    param([double]$Value, [double]$Warn, [double]$Crit)
    switch (Get-Level $Value $Warn $Crit) { 'CRIT' { 'c-bad' } 'WARN' { 'c-mid' } default { 'c-good' } }
}

function New-KpiCard {
    param([string]$Label, [string]$Value, [string]$Sub, [string]$Cls = '')
    return "<div class='card'><div class='lbl'>$(HtmlEnc $Label)</div><div class='kpi $Cls'>$(HtmlEnc $Value)</div><div class='muted'>$(HtmlEnc $Sub)</div></div>"
}

function New-Sparkline {
    param([double[]]$Values, [double]$Warn, [string]$Id, [string]$Color = '#ff1f45')
    if (-not $Values -or $Values.Count -lt 2) { return "<div class='muted'>Zu wenig Messpunkte für ein Diagramm.</div>" }
    $inv = [Globalization.CultureInfo]::InvariantCulture
    $w = 600; $h = 100; $n = $Values.Count
    $pts = New-Object System.Collections.Generic.List[string]
    for ($i = 0; $i -lt $n; $i++) {
        $x = [double]($i / ($n - 1) * $w)
        $v = [Math]::Max(0, [Math]::Min(100, $Values[$i]))
        $y = [double]($h - 2 - ($v / 100 * ($h - 4)))
        $pts.Add($x.ToString('0.#', $inv) + ',' + $y.ToString('0.#', $inv))
    }
    $line = $pts -join ' '
    $wy = ([double]($h - 2 - ($Warn / 100 * ($h - 4)))).ToString('0.#', $inv)
    return "<svg viewBox='0 0 $w $h' preserveAspectRatio='none' role='img'>" +
        "<defs><linearGradient id='$Id' x1='0' y1='0' x2='0' y2='1'><stop offset='0' stop-color='$Color' stop-opacity='.35'/><stop offset='1' stop-color='$Color' stop-opacity='0'/></linearGradient></defs>" +
        "<line x1='0' y1='$wy' x2='$w' y2='$wy' class='thr'/>" +
        "<polygon points='0,$h $line $w,$h' fill='url(#$Id)'/>" +
        "<polyline points='$line' fill='none' stroke='$Color' stroke-width='2' stroke-linejoin='round' vector-effect='non-scaling-stroke'/></svg>"
}

function New-ConsumerTable {
    param([string]$Title, $List)
    $rows = foreach ($g in $List) {
        $sub = New-Object System.Collections.Generic.List[string]
        $sub.Add([string]$g.Name)
        if ($g.Dienste)  { $sub.Add('Dienste: ' + $g.Dienste) }
        if ($g.Firma)    { $sub.Add($g.Firma) }
        if ($g.Signatur) { $sub.Add($g.Signatur) }
        if ($g.Pfad)     { $sub.Add($g.Pfad) }
        "<tr><td><div>$(HtmlEnc $g.Label)</div><div class='muted small'>$(HtmlEnc ($sub -join ' · '))</div></td>" +
        "<td class='num'>$($g.Pids.Count)</td><td class='num $(Get-CssLevel $g.Cpu 15 30)'>$('{0:N1} %' -f $g.Cpu)</td>" +
        "<td class='num'>$('{0:N0} %' -f $g.Peak)</td><td class='num'>$(Format-Bytes $g.Ws)</td><td class='num'>$('{0:N1}' -f $g.IoMBs)</td></tr>"
    }
    return "<div><div class='tt'>$(HtmlEnc $Title)</div><table><thead><tr><th>Programm</th><th class='num'>Proz.</th><th class='num'>Ø CPU</th><th class='num'>Spitze</th><th class='num'>RAM</th><th class='num'>E/A MB/s</th></tr></thead><tbody>$($rows -join '')</tbody></table></div>"
}

function New-HtmlReport {
    param([string]$Health, [int]$Score, $Causes, [int[]]$Counts)
    $title = if ($Kunde) { "$Kunde – $env:COMPUTERNAME" } else { $env:COMPUTERNAME }
    $L  = $script:Live
    $sb = New-Object System.Text.StringBuilder
    $css = @'
:root{--bg:#07070a;--panel:#101015;--panel2:#16161d;--line:#24242d;--text:#e6e6ec;--dim:#8b8b99;--neon:#ff1f45;--good:#28ff78;--mid:#ffc400;--bad:#ff2f4f;--info:#7896b9}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font:14px/1.5 "Segoe UI",system-ui,-apple-system,sans-serif}
.wrap{max-width:1200px;margin:0 auto;padding:28px 24px 48px}
header{display:flex;justify-content:space-between;align-items:flex-end;gap:16px;flex-wrap:wrap;border-bottom:1px solid #3a0a14;padding-bottom:18px;margin-bottom:24px}
.brand{font-weight:800;font-size:30px;letter-spacing:.08em;color:var(--neon);text-shadow:0 0 6px rgba(255,31,69,.85),0 0 18px rgba(255,31,69,.55),0 0 40px rgba(255,31,69,.35)}
.brand span{font-size:15px;font-weight:600;letter-spacing:.14em;color:var(--text);text-shadow:none;margin-left:6px}
.meta{color:var(--dim);margin-top:6px;font-size:13px}
.author{color:var(--dim);font-size:12px;text-align:right}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:14px}
.grid.two{grid-template-columns:repeat(auto-fit,minmax(460px,1fr))}
.card{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:16px 18px}
.lbl{color:var(--dim);font-size:12px;text-transform:uppercase;letter-spacing:.08em}
.kpi{font-size:30px;font-weight:700;line-height:1.2;margin:4px 0}
.kpi small{font-size:14px;color:var(--dim);font-weight:400}
.health{border-width:2px}
.health.good{border-color:var(--good);box-shadow:0 0 22px rgba(40,255,120,.22)}.health.good .kpi{color:var(--good)}
.health.mid{border-color:var(--mid);box-shadow:0 0 22px rgba(255,196,0,.22)}.health.mid .kpi{color:var(--mid)}
.health.bad{border-color:var(--bad);box-shadow:0 0 22px rgba(255,47,79,.3)}.health.bad .kpi{color:var(--bad)}
.c-good{color:var(--good)}.c-mid{color:var(--mid)}.c-bad{color:var(--bad)}
h2{font-size:14px;letter-spacing:.14em;text-transform:uppercase;color:var(--neon);margin:32px 0 12px;text-shadow:0 0 10px rgba(255,31,69,.45)}
.causes ol{margin:0;padding-left:22px}.causes li{margin:10px 0}.causes .t{font-weight:600}
.e{color:var(--dim);margin-top:3px}
.okmsg{color:var(--good);margin:0}
.chart svg{width:100%;height:110px;display:block;margin-top:10px}
.thr{stroke:var(--mid);stroke-opacity:.5;stroke-dasharray:4 4;vector-effect:non-scaling-stroke}
.tt{color:var(--dim);font-size:12px;text-transform:uppercase;letter-spacing:.08em;margin:0 0 8px}
table{width:100%;border-collapse:separate;border-spacing:0;background:var(--panel);border:1px solid var(--line);border-radius:12px;overflow:hidden}
th,td{text-align:left;padding:9px 12px;border-bottom:1px solid var(--line);vertical-align:top}
th{background:var(--panel2);color:var(--dim);font-weight:600;font-size:11px;text-transform:uppercase;letter-spacing:.08em}
tbody tr:last-child td{border-bottom:0}
tr.cat td{background:var(--panel2);color:var(--neon);font-weight:700;font-size:12px;letter-spacing:.1em;text-transform:uppercase}
.num{text-align:right;white-space:nowrap;font-variant-numeric:tabular-nums}
.muted{color:var(--dim)}.small{font-size:12px;overflow-wrap:anywhere}
.pill{display:inline-block;padding:2px 9px;border-radius:999px;font-size:11px;font-weight:700;letter-spacing:.05em;border:1px solid;white-space:nowrap}
.pill.CRIT{color:var(--bad);background:rgba(255,47,79,.12)}
.pill.WARN{color:var(--mid);background:rgba(255,196,0,.1)}
.pill.INFO{color:var(--info);background:rgba(120,150,185,.1)}
.pill.OK{color:var(--good);background:rgba(40,255,120,.08)}
.pill.SKIP{color:var(--dim);background:transparent}
.note{margin-top:8px}
footer{margin-top:40px;color:var(--dim);font-size:12px;text-align:center}
@media print{:root{--bg:#fff;--panel:#fff;--panel2:#f3f3f5;--line:#d5d5da;--text:#111;--dim:#555;--good:#0a8a3a;--mid:#a86e00;--bad:#c4001f;--info:#3d5a80}.brand,h2{text-shadow:none}.card{box-shadow:none!important}tr,.card{break-inside:avoid}}
'@

    [void]$sb.Append("<!DOCTYPE html><html lang='de'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>")
    [void]$sb.Append("<title>$(HtmlEnc $BrandName) – $(HtmlEnc $title)</title><style>$css</style></head><body><div class='wrap'>")
    [void]$sb.Append("<header><div><div class='brand'>CLIENT CHECKER<span>by VER-IT</span></div>")
    [void]$sb.Append("<div class='meta'>$(HtmlEnc $title) · $(HtmlEnc $script:OsText) · $(Get-Date -Format 'dd.MM.yyyy HH:mm') Uhr</div></div>")
    [void]$sb.Append("<div class='author'>$(HtmlEnc $BrandAuthor)<br>Version $ScriptVersion</div></header>")

    # Kacheln
    $hCls = @{ Gut = 'good'; Mittel = 'mid'; Schlecht = 'bad' }[$Health]
    [void]$sb.Append("<section class='grid'>")
    [void]$sb.Append("<div class='card health $hCls'><div class='lbl'>Gesamtzustand</div><div class='kpi'>$Health <small>$Score/100</small></div><div class='muted'>$($Counts[0]) kritisch · $($Counts[1]) Warnungen · $($Counts[2]) Hinweise</div></div>")
    if ($L) {
        [void]$sb.Append((New-KpiCard 'Prozessor Ø' ('{0:N0} %' -f $L.CpuAvg) ('Spitze {0:N0} % · {1} Threads' -f $L.CpuMax, $L.Cores) (Get-CssLevel $L.CpuAvg $Config.CpuWarn $Config.CpuCrit)))
        [void]$sb.Append((New-KpiCard 'Arbeitsspeicher Ø' ('{0:N0} %' -f $L.RamAvg) ('Spitze {0:N0} % von {1:N0} GB' -f $L.RamMax, $script:RamInstalledGB) (Get-CssLevel $L.RamAvg $Config.RamWarn $Config.RamCrit)))
        [void]$sb.Append((New-KpiCard 'Datenträger Ø' ('{0:N0} %' -f $L.BusyAvg) ('aktiv · Antwortzeit Ø {0:N0} ms' -f $L.LatAvg) (Get-CssLevel $L.BusyAvg $Config.DiskBusyWarn $Config.DiskBusyCrit)))
    }
    $diskTxt = if ($script:SysDisk) { '{0} · {1}' -f $script:SysDisk.Media, $script:SysDisk.Name } else { 'Systemlaufwerk unbekannt' }
    [void]$sb.Append((New-KpiCard 'Hardware' ('{0:N0} GB RAM' -f $script:RamInstalledGB) (([string]$script:CPU.Name -replace '\s+', ' ').Trim() + ' · ' + $diskTxt)))
    [void]$sb.Append('</section>')

    # Ursachen
    [void]$sb.Append("<h2>Wahrscheinlichste Ursachen</h2><div class='card causes'>")
    if ($Causes.Count) {
        [void]$sb.Append('<ol>')
        foreach ($c in $Causes) {
            [void]$sb.Append("<li><span class='pill $($c.Status)'>$($StatusTextHtml[$c.Status])</span> <span class='t'>$(HtmlEnc $c.Ursache)</span>")
            if ($c.Empfehlung) { [void]$sb.Append("<div class='e'>» $(HtmlEnc $c.Empfehlung)</div>") }
            [void]$sb.Append('</li>')
        }
        [void]$sb.Append('</ol>')
    } else {
        [void]$sb.Append("<p class='okmsg'>Keine eindeutige Bremse gefunden. Messung wiederholen, während der PC gerade langsam ist – bei zeitweisen Hängern länger messen (-Sekunden 180).</p>")
    }
    [void]$sb.Append('</div>')

    # Live-Messung
    if ($L) {
        $s = $L.Samples
        [void]$sb.Append("<h2>Live-Messung · $([Math]::Round($L.Seconds)) Sekunden</h2><section class='grid'>")
        $charts = @(
            @{ T = 'Prozessor';           P = 'Cpu';      W = $Config.CpuWarn;      Sub = ('Ø {0:N0} % · Spitze {1:N0} %' -f $L.CpuAvg, $L.CpuMax) }
            @{ T = 'Arbeitsspeicher';     P = 'Ram';      W = $Config.RamWarn;      Sub = ('Ø {0:N0} % · Spitze {1:N0} %' -f $L.RamAvg, $L.RamMax) }
            @{ T = 'Datenträger (aktiv)'; P = 'DiskBusy'; W = $Config.DiskBusyWarn; Sub = ('Ø {0:N0} % · Antwortzeit Ø {1:N0} ms' -f $L.BusyAvg, $L.LatAvg) }
        )
        $ci = 0
        foreach ($ch in $charts) {
            $ci++
            $vals = [double[]]@($s | ForEach-Object { [double]$_.($ch.P) })
            [void]$sb.Append("<div class='card chart'><div class='lbl'>$(HtmlEnc $ch.T)</div><div class='muted'>$(HtmlEnc $ch.Sub)</div>$(New-Sparkline -Values $vals -Warn $ch.W -Id "spark$ci")</div>")
        }
        [void]$sb.Append('</section>')

        $topC = @($script:Groups | Where-Object { $_.Cpu -ge 0.1 } | Sort-Object Cpu -Descending | Select-Object -First $Config.TopN)
        $topR = @($script:Groups | Sort-Object Ws -Descending | Select-Object -First $Config.TopN)
        [void]$sb.Append("<h2>Top-Verbraucher</h2><section class='grid two'>")
        [void]$sb.Append((New-ConsumerTable 'Nach Prozessor' $topC))
        [void]$sb.Append((New-ConsumerTable 'Nach Arbeitsspeicher' $topR))
        [void]$sb.Append('</section>')
    }

    # Alle Prüfungen
    [void]$sb.Append("<h2>Alle Prüfungen</h2><table><thead><tr><th>Status</th><th>Prüfung</th><th>Ergebnis</th></tr></thead><tbody>")
    foreach ($cat in @($script:Results | ForEach-Object { $_.Kategorie } | Select-Object -Unique)) {
        [void]$sb.Append("<tr class='cat'><td colspan='3'>$(HtmlEnc $cat)</td></tr>")
        foreach ($r in @($script:Results | Where-Object { $_.Kategorie -eq $cat })) {
            $emp = if ($r.Empfehlung -and $r.Status -ne 'OK') { "<div class='e'>» $(HtmlEnc $r.Empfehlung)</div>" } else { '' }
            [void]$sb.Append("<tr><td><span class='pill $($r.Status)'>$($StatusTextHtml[$r.Status])</span></td><td>$(HtmlEnc $r.Pruefung)</td><td>$(HtmlEnc $r.Detail)$emp</td></tr>")
        }
    }
    [void]$sb.Append('</tbody></table>')

    # Autostart
    if (@($script:AutostartItems).Count) {
        $items = @($script:AutostartItems | Sort-Object -Property @{ Expression = { $_.Aktiv }; Descending = $true }, @{ Expression = { $_.Name }; Descending = $false })
        [void]$sb.Append("<h2>Autostart</h2><table><thead><tr><th>Status</th><th>Programm</th><th>Hersteller</th><th>Ort</th><th>Benutzer</th></tr></thead><tbody>")
        foreach ($a in $items) {
            $pill = if ($a.Aktiv) { "<span class='pill INFO'>AKTIV</span>" } else { "<span class='pill SKIP'>AUS</span>" }
            [void]$sb.Append("<tr><td>$pill</td><td><div>$(HtmlEnc $a.Name)</div><div class='muted small'>$(HtmlEnc (Get-Short $a.Befehl 140))</div></td><td>$(HtmlEnc $a.Hersteller)</td><td>$(HtmlEnc $a.Ort)</td><td>$(HtmlEnc $a.Benutzer)</td></tr>")
        }
        [void]$sb.Append('</tbody></table>')
        [void]$sb.Append("<p class='muted note'>Ausschalten: Einstellungen &gt; Apps &gt; Autostart (oder Task-Manager &gt; Autostart-Apps).</p>")
    }

    $dur = [Math]::Round(((Get-Date) - $startTime).TotalSeconds)
    [void]$sb.Append("<footer>$(HtmlEnc $BrandName) v$ScriptVersion · $(HtmlEnc $BrandAuthor) · Laufzeit $dur s · Das Skript hat nur gelesen und nichts verändert.</footer></div></body></html>")
    return $sb.ToString()
}
#endregion

#region Ablauf --------------------------------------------------------------------------------
Show-Banner
$script:IsAdmin = $false
try { $script:IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) } catch { }

# Basisdaten vorab sammeln, damit die Live-Messung danach nicht verfälscht wird
$script:OS    = Get-Cim -Class Win32_OperatingSystem
$script:CS    = Get-Cim -Class Win32_ComputerSystem
$script:CPU   = @(Get-Cim -Class Win32_Processor)[0]
$script:CV    = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue
$script:Build = [int]$script:CV.CurrentBuildNumber
$osVer = if ($script:CV.DisplayVersion) { $script:CV.DisplayVersion } else { $script:CV.ReleaseId }
$script:OsText  = '{0} {1} (Build {2}.{3})' -f ([string]$script:OS.Caption -replace '^Microsoft\s+', ''), $osVer, $script:Build, $script:CV.UBR
$script:SysDisk = Get-SystemDiskInfo
$script:RamModules = @(Get-Cim -Class Win32_PhysicalMemory)
$script:RamInstalledGB = if ($script:RamModules.Count) {
    [Math]::Round(([double]($script:RamModules | Measure-Object -Property Capacity -Sum).Sum) / 1GB, 1)
} else {
    [Math]::Round([double]$script:CS.TotalPhysicalMemory / 1GB, 1)
}

$who = if ($Kunde) { "$Kunde  ·  $env:COMPUTERNAME" } else { $env:COMPUTERNAME }
Write-C ('  ' + $who) 'Text' -NoNewline
Write-C ('  ·  ' + $script:OsText) 'Dim'
$hw = '{0}  ·  {1:N0} GB RAM' -f (([string]$script:CPU.Name -replace '\s+', ' ').Trim()), $script:RamInstalledGB
if ($script:SysDisk) { $hw += '  ·  {0} ({1})' -f $script:SysDisk.Media, $script:SysDisk.Name }
Write-C ('  ' + $hw) 'Dim'
if (-not $script:IsAdmin) {
    Write-Host ''
    Write-Wrapped '! Ohne Adminrechte fehlen einige Prüfungen (Startzeit, Datenträger-Zustand, Temperatur). Besser: PowerShell per Rechtsklick "Als Administrator ausführen" starten.' 'Mid' 2
}
$script:StepTotal = if ($OhneNetzwerk) { 9 } else { 10 }
$since = (Get-Date).AddDays(-$Config.EventDays)

# 1. Live-Messung ------------------------------------------------------------------------------
Write-Step ('Live-Messung ({0} Sekunden)' -f $Sekunden) 'Live-Messung'
Write-C '    PC jetzt so lassen, wie er langsam ist – Programme offen lassen, nichts schließen.' 'Dim'
$sysDiskNo = if ($script:SysDisk) { $script:SysDisk.Number } else { -1 }
$M = Invoke-LiveMeasurement -Duration $Sekunden -Interval $Config.IntervallSek -SysDiskNumber $sysDiskNo
$script:Quiet = $true
Add-LiveResults $M
$script:Quiet = $false
Show-LiveSummary
Write-Host ''
foreach ($r in @($script:Results)) { if (Test-ShowResult $r) { Write-Result $r } }

# 2. System und Windows ------------------------------------------------------------------------
Write-Step 'System und Windows' 'System'

Invoke-Check 'Windows-Version' {
    $edition = [string]$script:CV.EditionID
    if ($script:Build -lt 22000) {
        Add-Result -Status WARN -Pruefung 'Windows-Version' -Detail ($script:OsText + ' – Support beendet (Okt. 2025, verlängerte Updates für Privatgeräte bis 13.10.2026)') -Empfehlung 'Keine Sicherheitsupdates mehr. Auf Windows 11 aktualisieren, wenn die Hardware es unterstützt (App "PC-Integritätsprüfung") – sonst über ein neues Gerät nachdenken.' -Gewicht 15 -Ursache 'Windows 10 ohne Support'
    } elseif ($script:Build -lt $Config.Win11MinBuild -and $edition -notmatch 'Enterprise|Education') {
        Add-Result -Status WARN -Pruefung 'Windows-Version' -Detail ($script:OsText + ' – diese Version bekommt keine Updates mehr') -Empfehlung 'Einstellungen > Windows Update > "Nach Updates suchen" und das angebotene Funktionsupdate installieren.' -Gewicht 15 -Ursache 'Veraltete Windows-11-Version'
    } else {
        Add-Result -Status OK -Pruefung 'Windows-Version' -Detail $script:OsText
    }
}

Invoke-Check 'Letzter Neustart' {
    $up   = (Get-Date) - $script:OS.LastBootUpTime
    $fast = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power' -ErrorAction SilentlyContinue).HiberbootEnabled -eq 1
    $txt  = 'vor {0:N0} Tagen und {1} Stunden' -f [Math]::Floor($up.TotalDays), $up.Hours
    if ($fast) { $txt += ' (Schnellstart aktiv)' }
    if ($up.TotalDays -ge $Config.UptimeWarnDays) {
        $emp = 'PC neu starten.'
        if ($fast) { $emp += ' Wichtig: Wegen Schnellstart startet "Herunterfahren" Windows nicht frisch – immer "Neu starten" wählen.' }
        Add-Result -Status WARN -Pruefung 'Letzter Neustart' -Detail $txt -Empfehlung $emp -Gewicht 30 -Ursache ('Seit {0:N0} Tagen kein echter Neustart' -f [Math]::Floor($up.TotalDays))
    } else {
        Add-Result -Status OK -Pruefung 'Letzter Neustart' -Detail $txt
    }
}

Invoke-Check 'Ausstehender Neustart' {
    $pending = @()
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $pending += 'Windows-Komponenten' }
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $pending += 'Windows Update' }
    if ($pending.Count) {
        Add-Result -Status WARN -Pruefung 'Ausstehender Neustart' -Detail ('Neustart erforderlich für: ' + ($pending -join ', ')) -Empfehlung 'PC neu starten, damit die Updates fertig installiert werden.' -Gewicht 30 -Ursache 'Updates warten auf einen Neustart'
    } else {
        Add-Result -Status OK -Pruefung 'Ausstehender Neustart' -Detail 'Kein Neustart ausstehend'
    }
}

# 3. Hardware ----------------------------------------------------------------------------------
Write-Step 'Hardware' 'Hardware'

Invoke-Check 'Prozessor' {
    $c = $script:CPU
    Add-Result -Status INFO -Pruefung 'Prozessor' -Detail ('{0} – {1} Kerne / {2} Threads' -f (([string]$c.Name -replace '\s+', ' ').Trim()), $c.NumberOfCores, $c.NumberOfLogicalProcessors)
}

Invoke-Check 'Arbeitsspeicher (verbaut)' {
    $gb    = $script:RamInstalledGB
    $mods  = @($script:RamModules)
    $slots = [int](@(Get-Cim -Class Win32_PhysicalMemoryArray) | Measure-Object -Property MemoryDevices -Sum).Sum
    $modTxt = if ($mods.Count) { ($mods | ForEach-Object { '{0:N0} GB' -f ($_.Capacity / 1GB) }) -join ' + ' } else { 'Module unbekannt' }
    $speed  = ($mods | Where-Object { $_.Speed } | Select-Object -First 1).Speed
    $detail = '{0:N0} GB ({1}' -f $gb, $modTxt
    if ($slots -gt 0) { $detail += ', {0} von {1} Steckplätzen belegt' -f $mods.Count, $slots }
    if ($speed) { $detail += ', {0} MT/s' -f $speed }
    $detail += ')'
    if ($slots -gt $mods.Count -and $mods.Count -gt 0) { $up = 'Freier Steckplatz vorhanden – ein weiteres Modul nachrüsten (gleicher Typ und Takt).' }
    else { $up = 'Module gegen größere tauschen (bei Notebooks mit fest verlötetem RAM nicht möglich – Datenblatt prüfen).' }
    $ramFull = $script:Live -and $script:Live.RamAvg -ge $Config.RamWarn
    if ($gb -lt $Config.RamMinCritGB) {
        Add-Result -Status CRIT -Pruefung 'Arbeitsspeicher (verbaut)' -Detail $detail -Empfehlung ('Viel zu wenig RAM für Windows 10/11. ' + $up) -Gewicht 80 -Ursache ('Nur {0:N0} GB Arbeitsspeicher verbaut' -f $gb)
    } elseif ($gb -lt $Config.RamMinWarnGB) {
        Add-Result -Status WARN -Pruefung 'Arbeitsspeicher (verbaut)' -Detail $detail -Empfehlung ('Für Windows 11 mit Browser und Office knapp – 8 GB sind das Minimum, 16 GB empfehlenswert. ' + $up) -Gewicht $(if ($ramFull) { 60 } else { 25 }) -Ursache ('Nur {0:N0} GB Arbeitsspeicher verbaut' -f $gb)
    } else {
        Add-Result -Status OK -Pruefung 'Arbeitsspeicher (verbaut)' -Detail $detail
    }
}

Invoke-Check 'Systemlaufwerk' {
    $d = $script:SysDisk
    if (-not $d) { Add-Result -Status SKIP -Pruefung 'Systemlaufwerk' -Detail 'Datenträgertyp nicht ermittelbar (z. B. RAID oder fehlende Rechte)'; return }
    $typ = switch ($d.Media) { 'HDD' { 'HDD (Festplatte)' } 'SSD' { 'SSD' } 'SCM' { 'SCM' } default { 'Typ unbekannt' } }
    $detail = '{0} – {1}, {2}, {3:N0} GB' -f $d.Name, $typ, $d.Bus, $d.SizeGB
    if ($d.Media -eq 'HDD') {
        $gew = if ($script:Live -and $script:Live.BusyAvg -lt 30) { 70 } else { 90 }
        Add-Result -Status WARN -Pruefung 'Systemlaufwerk' -Detail $detail -Empfehlung 'SSD einbauen und Windows darauf umziehen (klonen). Das ist mit Abstand der größte Geschwindigkeitsgewinn: Start, Programme und Updates werden um ein Vielfaches schneller.' -Gewicht $gew -Ursache 'Windows läuft auf einer klassischen Festplatte (HDD)'
    } elseif ($d.Bus -eq 'USB') {
        Add-Result -Status WARN -Pruefung 'Systemlaufwerk' -Detail $detail -Empfehlung 'Windows von einem internen Laufwerk betreiben.' -Gewicht 50 -Ursache 'Windows läuft von einem USB-Laufwerk'
    } else {
        Add-Result -Status OK -Pruefung 'Systemlaufwerk' -Detail $detail
    }
}

Invoke-Check 'Datenträger-Zustand' {
    $status = 'OK'; $issues = @(); $infos = @()
    foreach ($pd in @(Get-PhysicalDisk -ErrorAction Stop)) {
        $n  = [string]$pd.FriendlyName
        $hs = switch ([string]$pd.HealthStatus) { '0' { 'Healthy' } '1' { 'Warning' } '2' { 'Unhealthy' } '5' { 'Unknown' } default { [string]$pd.HealthStatus } }
        if ($hs -eq 'Warning') { $issues += "$n meldet Zustand 'Warning'"; $status = Get-Worse $status 'WARN' }
        elseif ($hs -ne 'Healthy' -and $hs -ne 'Unknown') { $issues += "$n meldet Zustand '$hs'"; $status = 'CRIT' }
        if ($script:IsAdmin) {
            $rc = $pd | Get-StorageReliabilityCounter -ErrorAction SilentlyContinue
            if ($rc) {
                $parts = @()
                if ($null -ne $rc.Wear) {
                    $parts += 'Verschleiß {0} %' -f $rc.Wear
                    if ($rc.Wear -ge 90) { $issues += "$n zu $($rc.Wear) % verschlissen"; $status = 'CRIT' }
                    elseif ($rc.Wear -ge 70) { $issues += "$n zu $($rc.Wear) % verschlissen"; $status = Get-Worse $status 'WARN' }
                }
                if ($rc.Temperature -gt 0) {
                    $parts += '{0} °C' -f $rc.Temperature
                    if ($rc.Temperature -ge 65) { $issues += "$n ist $($rc.Temperature) °C heiß"; $status = Get-Worse $status 'WARN' }
                }
                if ($rc.ReadErrorsUncorrected -gt 0) { $issues += "$n hat $($rc.ReadErrorsUncorrected) nicht korrigierbare Lesefehler"; $status = 'CRIT' }
                if ($rc.PowerOnHours -gt 0) { $parts += '{0:N0} Betriebsstunden' -f $rc.PowerOnHours }
                if ($parts.Count) { $infos += '{0}: {1}' -f $n, ($parts -join ', ') }
            }
        }
    }
    foreach ($sm in @(Get-Cim -Namespace 'root/wmi' -Class MSStorageDriver_FailurePredictStatus)) {
        if ($sm.PredictFailure) { $issues += 'SMART meldet baldigen Ausfall eines Datenträgers'; $status = 'CRIT' }
    }
    $detail = if ($issues.Count) { $issues -join '; ' } elseif ($infos.Count) { $infos -join ' · ' } else { 'Alle Datenträger melden "Healthy"' }
    if (-not $script:IsAdmin) { $detail += ' (SMART-Details nur mit Adminrechten)' }
    switch ($status) {
        'CRIT' { Add-Result -Status CRIT -Pruefung 'Datenträger-Zustand' -Detail $detail -Empfehlung 'Sofort eine Datensicherung machen und den Datenträger tauschen.' -Gewicht 90 -Ursache 'Datenträger zeigt Anzeichen eines Defekts' }
        'WARN' { Add-Result -Status WARN -Pruefung 'Datenträger-Zustand' -Detail $detail -Empfehlung 'Datensicherung prüfen und Tausch einplanen.' -Gewicht 30 -Ursache 'Datenträger stark beansprucht' }
        default { Add-Result -Status OK -Pruefung 'Datenträger-Zustand' -Detail $detail }
    }
}

Invoke-Check 'Grafiktreiber' {
    $vcs = @(Get-Cim -Class Win32_VideoController)
    if (-not $vcs.Count) { Add-Result -Status SKIP -Pruefung 'Grafiktreiber' -Detail 'Keine Grafikkarte gefunden'; return }
    $basic = @($vcs | Where-Object { $_.InfFilename -eq 'display.inf' -or $_.Name -match 'Basic Display|Standard.?(VGA|Grafik|Anzeige)' })
    $txt = ($vcs | ForEach-Object {
        $date = if ($_.DriverDate) { ', ' + ([datetime]$_.DriverDate).ToString('MM/yyyy') } else { '' }
        '{0} (Treiber {1}{2})' -f $_.Name, $_.DriverVersion, $date
    }) -join '; '
    if ($basic.Count) {
        Add-Result -Status CRIT -Pruefung 'Grafiktreiber' -Detail $txt -Empfehlung 'Grafiktreiber vom PC-Hersteller oder von Intel/AMD/NVIDIA installieren. Ohne richtigen Treiber berechnet der Prozessor die Darstellung – Fenster und Videos ruckeln.' -Gewicht 65 -Ursache 'Kein richtiger Grafiktreiber installiert (Standard-Grafikadapter)'
    } else {
        Add-Result -Status OK -Pruefung 'Grafiktreiber' -Detail $txt
    }
}

Invoke-Check 'Temperatur' {
    if (-not $script:IsAdmin) { Add-Result -Status SKIP -Pruefung 'Temperatur' -Detail 'Nur mit Adminrechten lesbar'; return }
    $vals = @(@(Get-Cim -Namespace 'root/wmi' -Class MSAcpi_ThermalZoneTemperature) | ForEach-Object { [Math]::Round($_.CurrentTemperature / 10 - 273.15) } | Where-Object { $_ -gt 5 -and $_ -lt 125 })
    if (-not $vals.Count) { Add-Result -Status SKIP -Pruefung 'Temperatur' -Detail 'Vom Gerät nicht bereitgestellt'; return }
    $max = ($vals | Measure-Object -Maximum).Maximum
    $detail = '{0} °C (ACPI-Thermalzone – nicht bei jedem Gerät aussagekräftig)' -f $max
    $emp = 'Lüfter und Lüftungsschlitze von Staub befreien, Notebook nicht auf weicher Unterlage betreiben. Hitze führt zur Drosselung.'
    if ($max -ge 90) { Add-Result -Status CRIT -Pruefung 'Temperatur' -Detail $detail -Empfehlung $emp -Gewicht 70 -Ursache ('PC überhitzt ({0} °C)' -f $max) }
    elseif ($max -ge 80) { Add-Result -Status WARN -Pruefung 'Temperatur' -Detail $detail -Empfehlung $emp -Gewicht 45 -Ursache ('PC wird sehr warm ({0} °C)' -f $max) }
    else { Add-Result -Status OK -Pruefung 'Temperatur' -Detail $detail }
}

# 4. Speicherplatz -----------------------------------------------------------------------------
Write-Step 'Speicherplatz' 'Speicherplatz'

Invoke-Check 'Freier Speicher' {
    foreach ($ld in @(Get-Cim -Class Win32_LogicalDisk -Filter 'DriveType=3')) {
        if (-not $ld.Size) { continue }
        $freeGB  = [double]$ld.FreeSpace / 1GB
        $freePct = [Math]::Round([double]$ld.FreeSpace / [double]$ld.Size * 100)
        $isSys   = $ld.DeviceID -eq $env:SystemDrive
        $title   = 'Laufwerk {0}{1}' -f $ld.DeviceID, $(if ($isSys) { ' (Windows)' } else { '' })
        $detail  = '{0:N1} GB von {1:N0} GB frei ({2} %)' -f $freeGB, ([double]$ld.Size / 1GB), $freePct
        $emp     = 'Einstellungen > System > Speicher > "Bereinigungsempfehlungen" und "Temporäre Dateien" entfernen, große Dateien (Videos, Downloads) auslagern. Windows braucht für Updates mindestens 20–25 GB frei.'
        if ($isSys -and ($freeGB -lt $Config.FreeCritGB -or $freePct -lt $Config.FreeCritPct)) {
            Add-Result -Status CRIT -Pruefung $title -Detail $detail -Empfehlung $emp -Gewicht 75 -Ursache ('Windows-Laufwerk fast voll (nur {0:N1} GB frei)' -f $freeGB)
        } elseif ($isSys -and ($freeGB -lt $Config.FreeWarnGB -or $freePct -lt $Config.FreeWarnPct)) {
            Add-Result -Status WARN -Pruefung $title -Detail $detail -Empfehlung $emp -Gewicht 40 -Ursache ('Wenig Platz auf dem Windows-Laufwerk ({0:N1} GB frei)' -f $freeGB)
        } elseif (-not $isSys -and $freePct -lt $Config.FreeCritPct) {
            Add-Result -Status WARN -Pruefung $title -Detail $detail -Empfehlung 'Daten aufräumen oder auslagern.' -Gewicht 5
        } else {
            Add-Result -Status OK -Pruefung $title -Detail $detail
        }
    }
}

Invoke-Check 'Temporäre Dateien' {
    $paths = [ordered]@{
        'Benutzer-Temp' = $env:TEMP
        'Windows-Temp'  = (Join-Path $env:SystemRoot 'Temp')
        'Update-Cache'  = (Join-Path $env:SystemRoot 'SoftwareDistribution\Download')
    }
    $total = [long]0; $parts = @(); $partial = $false
    foreach ($k in $paths.Keys) {
        $fs = Get-FolderSize -Path $paths[$k] -MaxSeconds 8
        if ($fs) {
            $total += $fs.Bytes
            $parts += '{0} {1}' -f $k, (Format-Bytes $fs.Bytes)
            if ($fs.Partial) { $partial = $true }
        }
    }
    $detail = (Format-Bytes $total) + $(if ($partial) { ' oder mehr' } else { '' }) + ' – ' + ($parts -join ', ')
    if ($total -ge $Config.TempWarnGB * 1GB) {
        Add-Result -Status INFO -Pruefung 'Temporäre Dateien' -Detail $detail -Empfehlung 'Einstellungen > System > Speicher > Temporäre Dateien: alles außer "Downloads" anhaken und entfernen.' -Gewicht 10
    } else {
        Add-Result -Status OK -Pruefung 'Temporäre Dateien' -Detail $detail
    }
}

# 5. Autostart ---------------------------------------------------------------------------------
Write-Step 'Autostart' 'Autostart'

Invoke-Check 'Autostart-Programme' {
    $script:AutostartItems = @(Get-AutostartItems)
    $on = @($script:AutostartItems | Where-Object { $_.Aktiv })
    $names = ($on | Select-Object -First 15 | ForEach-Object { $_.Name }) -join ', '
    $detail = '{0} aktiv, {1} deaktiviert' -f $on.Count, ($script:AutostartItems.Count - $on.Count)
    if ($on.Count) { $detail += ' – ' + $names + $(if ($on.Count -gt 15) { ' ...' } else { '' }) }
    if ($on.Count -gt $Config.AutostartWarn) {
        Add-Result -Status WARN -Pruefung 'Autostart-Programme' -Detail $detail -Empfehlung 'Einstellungen > Apps > Autostart: alles ausschalten, was nicht direkt nach dem Start gebraucht wird. Anlassen: Virenschutz, Touchpad- und Audio-Tools, OneDrive (falls genutzt).' -Gewicht 40 -Ursache ('{0} Programme starten automatisch mit Windows' -f $on.Count)
    } else {
        Add-Result -Status OK -Pruefung 'Autostart-Programme' -Detail $detail
    }
}

# 6. Sicherheit und unerwünschte Software ------------------------------------------------------
Write-Step 'Virenschutz und unerwünschte Software' 'Sicherheit'

Invoke-Check 'Virenschutz' {
    $av = @(Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName AntiVirusProduct -ErrorAction Stop)
    $list = @(foreach ($a in $av) {
        $hex = '{0:X6}' -f [long]$a.productState
        [pscustomobject]@{
            Name    = [string]$a.displayName
            Aktiv   = $hex.Substring(2, 2) -in '10', '11'
            Aktuell = $hex.Substring(4, 2) -eq '00'
            MS      = [string]$a.displayName -match 'Windows Defender|Microsoft Defender'
        }
    })
    $active = @($list | Where-Object { $_.Aktiv })
    $names  = ($list | ForEach-Object { '{0} ({1}{2})' -f $_.Name, $(if ($_.Aktiv) { 'aktiv' } else { 'inaktiv' }), $(if ($_.Aktiv -and -not $_.Aktuell) { ', veraltet' } else { '' }) }) -join '; '
    if (-not $active.Count) {
        Add-Result -Status CRIT -Pruefung 'Virenschutz' -Detail $(if ($names) { $names } else { 'Kein Virenschutz registriert' }) -Empfehlung 'Windows-Sicherheit öffnen > Viren- und Bedrohungsschutz einschalten.'
    } elseif ($active.Count -gt 1) {
        Add-Result -Status WARN -Pruefung 'Virenschutz' -Detail $names -Empfehlung 'Nur einen Virenschutz behalten. Den Fremdscanner unter Einstellungen > Apps > Installierte Apps deinstallieren – Microsoft Defender schaltet sich danach automatisch ein.' -Gewicht 60 -Ursache ('Mehrere Virenscanner gleichzeitig aktiv: ' + (($active | ForEach-Object { $_.Name }) -join ', '))
    } elseif (-not $active[0].Aktuell) {
        Add-Result -Status WARN -Pruefung 'Virenschutz' -Detail $names -Empfehlung 'Abgelaufene Testversion? Dann deinstallieren (Defender übernimmt). Sonst Signaturen aktualisieren.' -Gewicht 20 -Ursache 'Virenschutz veraltet – evtl. abgelaufene Testversion'
    } elseif (-not $active[0].MS) {
        Add-Result -Status INFO -Pruefung 'Virenschutz' -Detail $names -Empfehlung 'Drittanbieter-Virenschutz aktiv. Ist es eine vorinstallierte Testversion (McAfee, Norton ...), lohnt sich die Deinstallation – Microsoft Defender reicht für Privat-PCs und bremst weniger.' -Gewicht 15
    } else {
        Add-Result -Status OK -Pruefung 'Virenschutz' -Detail $names
    }
}

Invoke-Check 'Microsoft Defender' {
    $mp = Get-MpComputerStatus -ErrorAction Stop
    if (-not $mp.AntivirusEnabled -or [string]$mp.AMRunningMode -match 'Passive|Not running|EDR') {
        Add-Result -Status INFO -Pruefung 'Microsoft Defender' -Detail 'Nicht aktiv – ein anderer Virenschutz übernimmt'
        return
    }
    $quick = if ($mp.QuickScanEndTime) { ([datetime]$mp.QuickScanEndTime).ToString('dd.MM.yyyy') } else { 'nie' }
    $detail = 'Echtzeitschutz {0}, Signaturen {1} Tag(e) alt, letzter Schnellscan {2}' -f $(if ($mp.RealTimeProtectionEnabled) { 'an' } else { 'AUS' }), $mp.AntivirusSignatureAge, $quick
    if (-not $mp.RealTimeProtectionEnabled -or $mp.AntivirusSignatureAge -gt 7) {
        Add-Result -Status WARN -Pruefung 'Microsoft Defender' -Detail $detail -Empfehlung 'Windows-Sicherheit öffnen, Echtzeitschutz einschalten und unter Schutzupdates "Nach Updates suchen".'
    } else {
        Add-Result -Status OK -Pruefung 'Microsoft Defender' -Detail $detail
    }
}

Invoke-Check 'Gefundene Bedrohungen' {
    $threats = @(Get-MpThreat -ErrorAction Stop)
    $active  = @($threats | Where-Object { $_.IsActive })
    $recent  = @(Get-MpThreatDetection -ErrorAction SilentlyContinue | Where-Object { $_.InitialDetectionTime -gt (Get-Date).AddDays(-30) })
    $nameOf  = @{}
    foreach ($t in $threats) { $nameOf[[string]$t.ThreatID] = [string]$t.ThreatName }
    if ($active.Count) {
        $n = ($active | ForEach-Object { $_.ThreatName } | Select-Object -Unique) -join ', '
        Add-Result -Status CRIT -Pruefung 'Gefundene Bedrohungen' -Detail ('Aktiv: ' + $n) -Empfehlung 'Windows-Sicherheit > Viren- und Bedrohungsschutz > Schutzverlauf: Bedrohung entfernen. Danach unter Scanoptionen den "Microsoft Defender Offline-Scan" ausführen.' -Gewicht 70 -Ursache ('Aktive Schadsoftware erkannt: ' + $n)
    } elseif ($recent.Count) {
        $n = ($recent | ForEach-Object { $nameOf[[string]$_.ThreatID] } | Where-Object { $_ } | Select-Object -Unique) -join ', '
        Add-Result -Status WARN -Pruefung 'Gefundene Bedrohungen' -Detail ('In den letzten 30 Tagen erkannt und behandelt: ' + $(if ($n) { $n } else { '{0} Fund(e)' -f $recent.Count })) -Empfehlung 'Im Schutzverlauf prüfen, ob alles entfernt wurde. Vorsichtshalber einen "Microsoft Defender Offline-Scan" ausführen.' -Gewicht 20
    } else {
        Add-Result -Status OK -Pruefung 'Gefundene Bedrohungen' -Detail 'Keine Funde in den letzten 30 Tagen'
    }
}

Invoke-Check 'Unerwünschte Programme' {
    $apps = @(Get-InstalledApps)
    $hits = New-Object System.Collections.Generic.List[object]
    foreach ($a in $apps) {
        foreach ($p in $PupPatterns) {
            if ($a.Name -match $p.Muster) { $hits.Add([pscustomobject]@{ Name = $a.Name; Art = $p.Art }); break }
        }
    }
    if ($hits.Count) {
        $detail = ($hits | ForEach-Object { '{0} [{1}]' -f $_.Name, $_.Art }) -join '; '
        $short  = ($hits | Select-Object -First 3 | ForEach-Object { $_.Name }) -join ', '
        Add-Result -Status WARN -Pruefung 'Unerwünschte Programme' -Detail $detail -Empfehlung 'Einstellungen > Apps > Installierte Apps: diese Programme deinstallieren. Sie bringen unter Windows 10/11 nichts, laufen aber im Hintergrund mit. Danach einen vollständigen Scan mit Microsoft Defender machen.' -Gewicht 45 -Ursache ('Unnötige Zusatzsoftware installiert: ' + $short)
    } else {
        Add-Result -Status OK -Pruefung 'Unerwünschte Programme' -Detail ('{0} installierte Programme, nichts Auffälliges' -f $apps.Count)
    }
}

Invoke-Check 'Verdächtige Prozesse' {
    $cand = @{}
    foreach ($p in @(Get-Cim -Class Win32_Process -Property ProcessId, Name, ExecutablePath)) {
        $path = [string]$p.ExecutablePath
        if (-not $path -or $cand.ContainsKey($path)) { continue }
        if ($path -match '^[A-Z]:\\Users\\' -or $path -match '\\Windows\\Temp\\' -or ($path -match '^[A-Z]:\\ProgramData\\' -and $path -notmatch '\\ProgramData\\Microsoft\\')) {
            $cand[$path] = [string]$p.Name
        }
    }
    $bad = New-Object System.Collections.Generic.List[object]
    foreach ($path in $cand.Keys) {
        $sig = Get-AuthenticodeSignature -FilePath $path -ErrorAction SilentlyContinue
        if (-not $sig -or $sig.Status -ne 'Valid') { $bad.Add([pscustomobject]@{ Name = $cand[$path]; Pfad = $path }) }
    }
    if ($bad.Count) {
        $inTemp = @($bad | Where-Object { $_.Pfad -match '\\Temp\\|\\Downloads\\|\\Users\\Public\\' }).Count -gt 0
        $detail = ($bad | ForEach-Object { '{0} ({1})' -f $_.Name, $_.Pfad }) -join '; '
        Add-Result -Status WARN -Pruefung 'Verdächtige Prozesse' -Detail ('Nicht signiert, aus Benutzerordnern gestartet: ' + $detail) -Empfehlung 'Unbekannte Programme deinstallieren. Im Zweifel die Datei per Rechtsklick > "Mit Microsoft Defender überprüfen" scannen oder Windows-Sicherheit > Scanoptionen > "Microsoft Defender Offline-Scan" ausführen.' -Gewicht $(if ($inTemp) { 45 } else { 25 }) -Ursache 'Nicht signierte Programme laufen aus Benutzerordnern'
    } else {
        Add-Result -Status OK -Pruefung 'Verdächtige Prozesse' -Detail ('{0} Programme aus Benutzerordnern geprüft, alle signiert' -f $cand.Count)
    }
}

# 7. Windows Update ----------------------------------------------------------------------------
Write-Step 'Windows Update' 'Windows Update'

Invoke-Check 'Windows Update' {
    $session  = New-Object -ComObject Microsoft.Update.Session
    $searcher = $session.CreateUpdateSearcher()
    $count    = $searcher.GetTotalHistoryCount()
    if ($count -le 0) {
        Add-Result -Status WARN -Pruefung 'Windows Update' -Detail 'Kein Updateverlauf vorhanden' -Empfehlung 'Einstellungen > Windows Update > "Nach Updates suchen".'
        return
    }
    $hist = @($searcher.QueryHistory(0, [Math]::Min($count, 300)))
    $real = @($hist | Where-Object { $_.Operation -eq 1 -and $_.ResultCode -eq 2 -and $_.Title -notmatch 'KB2267602|KB4052623|Defender|Sicherheitsintelligenz|Security Intelligence' })
    $fail = @($hist | Where-Object { $_.Operation -eq 1 -and $_.ResultCode -in 4, 5 -and $_.Date -gt (Get-Date).AddDays(-30) })
    $last = $real | Sort-Object -Property Date -Descending | Select-Object -First 1
    if (-not $last) {
        Add-Result -Status WARN -Pruefung 'Windows Update' -Detail 'Keine erfolgreiche Update-Installation im Verlauf' -Empfehlung 'Einstellungen > Windows Update > "Nach Updates suchen" und alles installieren.' -Gewicht 15
        return
    }
    $age = [int]((Get-Date) - [datetime]$last.Date).TotalDays
    $detail = 'Zuletzt installiert am {0:dd.MM.yyyy} (vor {1} Tagen): {2}' -f ([datetime]$last.Date), $age, (Get-Short ([string]$last.Title) 90)
    if ($fail.Count) { $detail += ' · {0} fehlgeschlagene Installation(en) in 30 Tagen' -f $fail.Count }
    if ($age -gt $Config.UpdateWarnDays) {
        Add-Result -Status WARN -Pruefung 'Windows Update' -Detail $detail -Empfehlung 'Einstellungen > Windows Update > "Nach Updates suchen", alles installieren und neu starten.' -Gewicht 15 -Ursache 'Windows wurde länger nicht aktualisiert'
    } elseif ($fail.Count -ge 3) {
        Add-Result -Status WARN -Pruefung 'Windows Update' -Detail $detail -Empfehlung 'Updates scheitern wiederholt: Einstellungen > System > Problembehandlung > Andere Problembehandlungen > Windows Update ausführen.' -Gewicht 20 -Ursache 'Windows Update scheitert wiederholt'
    } else {
        Add-Result -Status OK -Pruefung 'Windows Update' -Detail $detail
    }
}

# 8. Energie -----------------------------------------------------------------------------------
Write-Step 'Energie' 'Energie'

Invoke-Check 'Energiesparplan' {
    $out  = (powercfg /getactivescheme 2>$null) | Out-String
    $guid = if ($out -match '([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})') { $Matches[1].ToLower() } else { '' }
    $plan = if ($out -match '\(([^)]+)\)\s*$') { $Matches[1] } else { $guid }
    if ($guid -eq 'a1841308-3541-4fab-bc81-f71556f20b4a') {
        Add-Result -Status WARN -Pruefung 'Energiesparplan' -Detail ('Aktiv: ' + $plan) -Empfehlung 'Systemsteuerung > Energieoptionen > "Ausbalanciert" wählen.' -Gewicht 45 -Ursache 'Energiesparplan "Energiesparmodus" bremst den Prozessor'
    } else {
        Add-Result -Status OK -Pruefung 'Energiesparplan' -Detail ('Aktiv: ' + $plan)
    }
    $ov = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Power\User\PowerSchemes' -ErrorAction SilentlyContinue
    if ([string]$ov.ActiveOverlayAcPowerScheme -eq '961cc777-2547-4f9d-8174-7d86181b8a7a') {
        Add-Result -Status WARN -Pruefung 'Energiemodus' -Detail 'Am Netzteil auf "Beste Energieeffizienz"' -Empfehlung 'Einstellungen > System > Energie (und Akku) > Energiemodus auf "Ausbalanciert" oder "Beste Leistung" stellen.' -Gewicht 40 -Ursache 'Energiemodus "Beste Energieeffizienz" bremst auch am Netzteil'
    }
}

Invoke-Check 'Akku' {
    $bat = @(Get-Cim -Class Win32_Battery)
    if (-not $bat.Count) { return }   # Desktop-PC
    $b = $bat[0]
    $onBattery = $b.BatteryStatus -eq 1
    $design = (@(Get-Cim -Namespace 'root/wmi' -Class BatteryStaticData) | Select-Object -First 1).DesignedCapacity
    $full   = (@(Get-Cim -Namespace 'root/wmi' -Class BatteryFullChargedCapacity) | Select-Object -First 1).FullChargedCapacity
    $wear   = if ($design -gt 0 -and $full -gt 0) { [Math]::Round([double]$full / [double]$design * 100) } else { $null }
    $detail = 'Ladestand {0} %, {1}' -f $b.EstimatedChargeRemaining, $(if ($onBattery) { 'im Akkubetrieb' } else { 'am Netzteil' })
    if ($wear) { $detail += ', Restkapazität {0} % vom Neuzustand' -f $wear }
    if ($onBattery) {
        Add-Result -Status INFO -Pruefung 'Akku' -Detail $detail -Empfehlung 'Im Akkubetrieb drosselt Windows die Leistung. Für volle Leistung das Netzteil anschließen.' -Gewicht 30 -Ursache 'Notebook läuft im Akkubetrieb (Windows drosselt die Leistung)'
    } elseif ($wear -and $wear -lt 50) {
        Add-Result -Status WARN -Pruefung 'Akku' -Detail $detail -Empfehlung 'Akku ist stark verschlissen – Tausch einplanen.' -Gewicht 5
    } else {
        Add-Result -Status OK -Pruefung 'Akku' -Detail $detail
    }
}

# 9. Stabilität --------------------------------------------------------------------------------
Write-Step ('Stabilität (letzte {0} Tage)' -f $Config.EventDays) 'Stabilität'

Invoke-Check 'Abstürze und Abschaltungen' {
    $kp = @(Get-Events @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Kernel-Power'; Id = 41; StartTime = $since } 200)
    $bs = @(Get-Events @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-WER-SystemErrorReporting'; Id = 1001; StartTime = $since } 200)
    if ($bs.Count) {
        $codes = @($bs | ForEach-Object { if ([string]$_.Properties[0].Value -match '0x[0-9a-fA-F]+') { $Matches[0] } } | Select-Object -Unique)
        Add-Result -Status CRIT -Pruefung 'Bluescreens' -Detail ('{0}× in {1} Tagen, Fehlercode: {2}' -f $bs.Count, $Config.EventDays, ($codes -join ', ')) -Empfehlung 'Treiber (Grafik, WLAN, Chipsatz) und BIOS beim Hersteller aktualisieren. Den Fehlercode nachschlagen – er verrät meist den Verursacher.' -Gewicht 35 -Ursache ('Bluescreens ({0}× in {1} Tagen)' -f $bs.Count, $Config.EventDays)
    }
    $hardOff = $kp.Count - $bs.Count
    if ($hardOff -ge 1) {
        $st = if ($hardOff -ge 3) { 'WARN' } else { 'INFO' }
        Add-Result -Status $st -Pruefung 'Unerwartet ausgeschaltet' -Detail ('{0}× ohne ordnungsgemäßes Herunterfahren' -f $hardOff) -Empfehlung 'Wurde der PC per Ein-/Aus-Taste ausgeschaltet, weil er hing? Dann sind die Ursachen oben der Grund. Sonst Stromversorgung (Netzteil, Akku, Steckdosenleiste) und Überhitzung prüfen.' -Gewicht $(if ($hardOff -ge 3) { 25 } else { 0 })
    }
    if (-not $bs.Count -and $hardOff -lt 1) { Add-Result -Status OK -Pruefung 'Abstürze und Abschaltungen' -Detail 'Keine Bluescreens oder harten Abschaltungen' }
}

Invoke-Check 'Datenträgerfehler' {
    $evs  = @(Get-Events @{ LogName = 'System'; Id = 7, 9, 11, 51, 55, 98, 129, 137, 153; StartTime = $since } 2000)
    $hard = @($evs | Where-Object { ($_.ProviderName -eq 'disk' -and $_.Id -in 7, 11, 51, 153) -or ($_.ProviderName -match '^(stornvme|storahci|iaStor\w*|nvme\w*)$' -and $_.Id -in 9, 11, 129) })
    $fsErr = @($evs | Where-Object { $_.ProviderName -eq 'Ntfs' -and $_.Id -in 55, 98, 137 -and $_.Level -le 3 })
    $what = @{ 7 = 'fehlerhafte Blöcke'; 9 = 'Zeitüberschreitungen'; 11 = 'Controllerfehler'; 51 = 'Fehler beim Auslagern'; 129 = 'Datenträger zurückgesetzt'; 153 = 'E/A-Wiederholungen' }
    if ($hard.Count) {
        $parts = $hard | Group-Object -Property Id | ForEach-Object { '{0}× {1}' -f $_.Count, $what[[int]$_.Name] }
        $disks = @($hard | ForEach-Object { if ([string]$_.Message -match 'Harddisk(\d+)') { [int]$Matches[1] } } | Select-Object -Unique)
        $onSys = (-not $disks.Count) -or (-not $script:SysDisk) -or ($disks -contains $script:SysDisk.Number)
        $detail = ($parts -join ', ')
        if ($disks.Count) { $detail += ' · betroffen: Datenträger ' + ($disks -join ', ') }
        if ($onSys) {
            Add-Result -Status CRIT -Pruefung 'Datenträgerfehler' -Detail $detail -Empfehlung 'Sofort eine Datensicherung machen und den Datenträger tauschen. Ein Datenträger mit Lese-/Schreibfehlern bremst das ganze System aus.' -Gewicht 85 -Ursache 'Windows-Laufwerk meldet Lese-/Schreibfehler – möglicherweise defekt'
        } else {
            Add-Result -Status WARN -Pruefung 'Datenträgerfehler' -Detail ($detail + ' (nicht das Windows-Laufwerk, z. B. USB-Stick oder zweite Platte)') -Empfehlung 'Betroffenen Datenträger sichern und prüfen.' -Gewicht 15
        }
    }
    if ($fsErr.Count) {
        Add-Result -Status WARN -Pruefung 'Dateisystem' -Detail ('{0} Meldung(en) über Dateisystemfehler' -f $fsErr.Count) -Empfehlung 'Explorer > Rechtsklick auf Laufwerk C: > Eigenschaften > Tools > "Prüfen".' -Gewicht 35 -Ursache 'Dateisystem meldet Fehler'
    }
    if (-not $hard.Count -and -not $fsErr.Count) { Add-Result -Status OK -Pruefung 'Datenträgerfehler' -Detail 'Keine Lese-/Schreibfehler protokolliert' }
}

Invoke-Check 'Hardwarefehler (WHEA)' {
    $wh  = @(Get-Events @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-WHEA-Logger'; StartTime = $since } 2000)
    $err = @($wh | Where-Object { $_.Level -le 2 })
    $wrn = @($wh | Where-Object { $_.Level -eq 3 })
    if ($err.Count) {
        Add-Result -Status CRIT -Pruefung 'Hardwarefehler (WHEA)' -Detail ('{0} schwere Hardwarefehler' -f $err.Count) -Empfehlung 'Hinweis auf defekte Hardware (RAM, Prozessor, PCIe-Gerät) oder Übertaktung. Start > "Windows-Speicherdiagnose" ausführen, BIOS und Chipsatz-Treiber aktualisieren.' -Gewicht 50 -Ursache 'Hardware meldet schwere Fehler (WHEA)'
    } elseif ($wrn.Count -ge 50) {
        Add-Result -Status WARN -Pruefung 'Hardwarefehler (WHEA)' -Detail ('{0} korrigierte Hardwarefehler' -f $wrn.Count) -Empfehlung 'Meist ein PCIe-Gerät oder dessen Treiber (z. B. WLAN, NVMe-SSD). Chipsatz-Treiber und BIOS aktualisieren.' -Gewicht 30 -Ursache ('Sehr viele korrigierte Hardwarefehler ({0}×)' -f $wrn.Count)
    } elseif ($wrn.Count) {
        Add-Result -Status INFO -Pruefung 'Hardwarefehler (WHEA)' -Detail ('{0} korrigierte Hardwarefehler (meist harmlos)' -f $wrn.Count)
    } else {
        Add-Result -Status OK -Pruefung 'Hardwarefehler (WHEA)' -Detail 'Keine Hardwarefehler protokolliert'
    }
}

Invoke-Check 'Hängende Programme' {
    $hang  = @(Get-Events @{ LogName = 'Application'; ProviderName = 'Application Hang'; Id = 1002; StartTime = $since } 500)
    $crash = @(Get-Events @{ LogName = 'Application'; ProviderName = 'Application Error'; Id = 1000; StartTime = $since } 500)
    $top = {
        param($List)
        ($List | Group-Object -Property { [string]$_.Properties[0].Value } | Sort-Object -Property Count -Descending | Select-Object -First 4 | ForEach-Object { '{0} ({1}×)' -f $_.Name, $_.Count }) -join ', '
    }
    if ($hang.Count -ge 5) {
        Add-Result -Status WARN -Pruefung 'Hängende Programme' -Detail ('{0}× "Keine Rückmeldung": {1}' -f $hang.Count, (& $top $hang)) -Empfehlung 'Betroffene Programme aktualisieren oder neu installieren. Bei Outlook: Add-Ins deaktivieren und das Postfach verkleinern.' -Gewicht 25 -Ursache ('Programme hängen häufig ({0}× in {1} Tagen)' -f $hang.Count, $Config.EventDays)
    } elseif ($hang.Count) {
        Add-Result -Status INFO -Pruefung 'Hängende Programme' -Detail ('{0}× "Keine Rückmeldung": {1}' -f $hang.Count, (& $top $hang))
    } else {
        Add-Result -Status OK -Pruefung 'Hängende Programme' -Detail 'Keine Hänger protokolliert'
    }
    if ($crash.Count -ge 10) {
        Add-Result -Status WARN -Pruefung 'Programmabstürze' -Detail ('{0}×: {1}' -f $crash.Count, (& $top $crash)) -Empfehlung 'Betroffene Programme aktualisieren oder neu installieren.' -Gewicht 10
    } elseif ($crash.Count) {
        Add-Result -Status INFO -Pruefung 'Programmabstürze' -Detail ('{0}×: {1}' -f $crash.Count, (& $top $crash))
    }
}

Invoke-Check 'Startzeit' {
    if (-not $script:IsAdmin) { Add-Result -Status SKIP -Pruefung 'Startzeit' -Detail 'Nur mit Adminrechten lesbar'; return }
    $log   = 'Microsoft-Windows-Diagnostics-Performance/Operational'
    $boots = @(Get-Events @{ LogName = $log; Id = 100 } 5)
    if (-not $boots.Count) { Add-Result -Status SKIP -Pruefung 'Startzeit' -Detail 'Keine Startmessungen im Protokoll'; return }
    $times = @($boots | ForEach-Object { $bd = Get-EventData $_; [double]$bd['BootTime'] / 1000 } | Where-Object { $_ -gt 0 })
    if (-not $times.Count) { Add-Result -Status SKIP -Pruefung 'Startzeit' -Detail 'Startmessungen nicht lesbar'; return }
    $avg = ($times | Measure-Object -Average).Average
    $deg = @(Get-Events @{ LogName = $log; Id = 101, 102, 103, 106, 109; StartTime = (Get-Date).AddDays(-60) } 300)
    $slow = @($deg | ForEach-Object {
            $d = Get-EventData $_
            $n = if ($d['FriendlyName']) { $d['FriendlyName'] } else { $d['Name'] }
            if ($n) { [pscustomobject]@{ Name = $n; Sek = [double]$d['DegradationTime'] / 1000 } }
        } | Group-Object -Property Name | ForEach-Object {
            [pscustomobject]@{ Name = $_.Name; Anzahl = $_.Count; Sek = ($_.Group | Measure-Object -Property Sek -Average).Average }
        } | Sort-Object -Property @{ Expression = { $_.Sek * $_.Anzahl }; Descending = $true } | Select-Object -First 4)
    $detail = 'Ø {0:N0} s (letzte {1} Starts, zuletzt {2:N0} s)' -f $avg, $times.Count, $times[0]
    if ($slow.Count) { $detail += ' · bremst den Start: ' + (($slow | ForEach-Object { '{0} (+{1:N0} s)' -f $_.Name, $_.Sek }) -join ', ') }
    $emp = 'Autostart ausmisten (siehe Autostart), die genannten Bremser aktualisieren oder entfernen.'
    if ($script:SysDisk -and $script:SysDisk.Media -eq 'HDD') { $emp += ' Mit einer SSD startet Windows meist in unter 30 Sekunden.' }
    if ($avg -ge $Config.BootCritSec) {
        Add-Result -Status CRIT -Pruefung 'Startzeit' -Detail $detail -Empfehlung $emp -Gewicht 35 -Ursache ('Windows-Start dauert Ø {0:N0} Sekunden' -f $avg)
    } elseif ($avg -ge $Config.BootWarnSec) {
        Add-Result -Status WARN -Pruefung 'Startzeit' -Detail $detail -Empfehlung $emp -Gewicht 25 -Ursache ('Windows-Start dauert Ø {0:N0} Sekunden' -f $avg)
    } else {
        Add-Result -Status OK -Pruefung 'Startzeit' -Detail $detail
    }
}

Invoke-Check 'Geräte und Treiber' {
    $bad = @(Get-Cim -Class Win32_PnPEntity -Filter 'ConfigManagerErrorCode <> 0' | Where-Object { $_.ConfigManagerErrorCode -notin 22, 45 })
    if ($bad.Count) {
        $detail = ($bad | Select-Object -First 6 | ForEach-Object { '{0} (Code {1})' -f $(if ($_.Name) { $_.Name } else { $_.DeviceID }), $_.ConfigManagerErrorCode }) -join '; '
        Add-Result -Status WARN -Pruefung 'Geräte und Treiber' -Detail $detail -Empfehlung 'Rechtsklick auf Start > Geräte-Manager: Geräte mit gelbem Warnsymbol > Rechtsklick > Treiber aktualisieren. Sonst den Treiber beim Hersteller laden.' -Gewicht 20 -Ursache ('{0} Gerät(e) ohne funktionierenden Treiber' -f $bad.Count)
    } else {
        Add-Result -Status OK -Pruefung 'Geräte und Treiber' -Detail 'Alle Geräte funktionieren'
    }
}

# 10. Netzwerk ---------------------------------------------------------------------------------
if (-not $OhneNetzwerk) {
    Write-Step 'Netzwerk und Internet' 'Netzwerk'

    Invoke-Check 'Netzwerkverbindung' {
        $ad = @(Get-NetAdapter -Physical -ErrorAction Stop | Where-Object { $_.Status -eq 'Up' })
        if (-not $ad.Count) {
            Add-Result -Status WARN -Pruefung 'Netzwerkverbindung' -Detail 'Kein aktiver Netzwerkadapter' -Empfehlung 'WLAN- oder LAN-Verbindung prüfen.'
            return
        }
        $wl  = @($ad | Where-Object { [string]$_.PhysicalMediaType -match '802\.11|Wireless' -or $_.InterfaceDescription -match 'Wi-?Fi|Wireless|WLAN|802\.11' })
        $lan = @($ad | Where-Object { $wl -notcontains $_ })
        $signal = $null; $ssid = ''
        if ($wl.Count) {
            foreach ($line in @(netsh wlan show interfaces 2>$null)) {
                if ($null -eq $signal -and $line -match '^\s*Signal\s*:\s*(\d+)\s*%') { $signal = [int]$Matches[1] }
                if (-not $ssid -and $line -match '^\s*SSID\s*:\s*(.+)$') { $ssid = $Matches[1].Trim() }
            }
        }
        if ($lan.Count) {
            $detail = 'LAN ({0})' -f $lan[0].LinkSpeed
        } else {
            $detail = 'WLAN'
            if ($ssid) { $detail += " '$ssid'" }
            $detail += ' ({0}{1})' -f $(if ($null -ne $signal) { "Signal $signal %, " } else { '' }), $wl[0].LinkSpeed
        }
        if (-not $lan.Count -and $null -ne $signal -and $signal -lt $Config.WlanWarnPct) {
            Add-Result -Status WARN -Pruefung 'Netzwerkverbindung' -Detail $detail -Empfehlung 'Näher an den Router, WLAN-Repeater/Mesh nutzen oder ein LAN-Kabel verwenden. Ein schwaches Signal bremst alles, was online läuft (Browser, Streaming, Cloud).' -Gewicht 35 -Ursache ('Schwaches WLAN-Signal ({0} %)' -f $signal)
        } else {
            Add-Result -Status OK -Pruefung 'Netzwerkverbindung' -Detail $detail
        }
    }

    Invoke-Check 'Router und Internet' {
        $gw = (@(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue) | Sort-Object -Property RouteMetric | Select-Object -First 1).NextHop
        if ($gw -and $gw -ne '0.0.0.0') {
            $p = Test-Ping $gw 6
            $d = if ($null -ne $p.Avg) { 'Router {0}: Ø {1:N0} ms, max. {2:N0} ms, {3} % Verlust' -f $gw, $p.Avg, $p.Max, $p.Loss } else { "Router $gw antwortet nicht auf Ping" }
            if ($null -ne $p.Avg -and ($p.Loss -ge 34 -or $p.Avg -gt 30)) {
                Add-Result -Status WARN -Pruefung 'Router' -Detail $d -Empfehlung 'Router neu starten und näher an den Router. Bei vielen WLANs in der Nachbarschaft im Router einen anderen Kanal oder 5 GHz nutzen.' -Gewicht 30 -Ursache 'Verbindung zum Router instabil (WLAN-Störungen?)'
            } else {
                Add-Result -Status OK -Pruefung 'Router' -Detail $d
            }
        }
        $p2  = Test-Ping '1.1.1.1' 6
        $dns = $null
        try {
            $sw = [Diagnostics.Stopwatch]::StartNew()
            [void][System.Net.Dns]::GetHostAddresses('www.microsoft.com')
            $dns = $sw.ElapsedMilliseconds
        } catch { }
        $d2 = if ($null -ne $p2.Avg) { 'Ping Ø {0:N0} ms, {1} % Verlust' -f $p2.Avg, $p2.Loss } else { 'Ping nicht möglich' }
        if ($null -ne $dns) { $d2 += ' · Namensauflösung {0} ms' -f $dns } else { $d2 += ' · Namensauflösung fehlgeschlagen' }
        if ($null -eq $p2.Avg -and $null -eq $dns) {
            Add-Result -Status WARN -Pruefung 'Internet' -Detail $d2 -Empfehlung 'Router und Internetanschluss prüfen.' -Gewicht 30 -Ursache 'Keine Internetverbindung'
        } elseif (($null -ne $p2.Avg -and ($p2.Avg -gt $Config.PingWarnMs -or $p2.Loss -ge 34)) -or ($null -ne $dns -and $dns -gt 500)) {
            Add-Result -Status WARN -Pruefung 'Internet' -Detail $d2 -Empfehlung 'Router neu starten. Bleibt es so: Geschwindigkeit mit einem Speedtest prüfen und ggf. beim Anbieter melden.' -Gewicht 30 -Ursache 'Internetverbindung langsam oder instabil'
        } else {
            Add-Result -Status OK -Pruefung 'Internet' -Detail $d2
        }
    }
}

# Ergebnis ------------------------------------------------------------------------------------
$crit  = @($script:Results | Where-Object { $_.Status -eq 'CRIT' }).Count
$warn  = @($script:Results | Where-Object { $_.Status -eq 'WARN' }).Count
$info  = @($script:Results | Where-Object { $_.Status -eq 'INFO' }).Count
$score = [Math]::Max(0, 100 - 40 * $crit - 10 * $warn)
$health = if ($score -ge 80) { 'Gut' } elseif ($score -ge 50) { 'Mittel' } else { 'Schlecht' }
$causes = @($script:Results |
    Where-Object { $_.Gewicht -ge 30 -and $_.Status -in 'WARN', 'CRIT', 'INFO' } |
    Sort-Object -Property @{ Expression = { $_.Gewicht }; Descending = $true }, @{ Expression = { $StatusRank[$_.Status] }; Descending = $true } |
    Select-Object -First 6)

$htmlPath = $null
try {
    if (-not (Test-Path -LiteralPath $ReportPath)) { New-Item -ItemType Directory -Path $ReportPath -Force | Out-Null }
    $base     = 'ClientCheck_{0}_{1}' -f $env:COMPUTERNAME, (Get-Date -Format 'yyyy-MM-dd_HHmm')
    $htmlPath = Join-Path $ReportPath "$base.html"
    $html     = New-HtmlReport -Health $health -Score $score -Causes $causes -Counts @($crit, $warn, $info)
    [IO.File]::WriteAllText($htmlPath, $html, (New-Object System.Text.UTF8Encoding $true))
    $csvEnc = if ($PSVersionTable.PSVersion.Major -ge 6) { 'utf8BOM' } else { 'UTF8' }
    $script:Results | Select-Object Kategorie, Pruefung, Status, Detail, Empfehlung, Gewicht |
        Export-Csv -LiteralPath (Join-Path $ReportPath "$base.csv") -Delimiter ';' -NoTypeInformation -Encoding $csvEnc
    foreach ($ext in 'html', 'csv') {
        Get-ChildItem -LiteralPath $ReportPath -Filter "ClientCheck_*.$ext" -ErrorAction SilentlyContinue |
            Sort-Object -Property LastWriteTime -Descending | Select-Object -Skip $Config.KeepReports |
            Remove-Item -Force -ErrorAction SilentlyContinue
    }
} catch {
    Write-C ('  Bericht konnte nicht gespeichert werden: ' + $_.Exception.Message) 'Bad'
    $htmlPath = $null
}

$dur = (Get-Date) - $startTime
Write-Host ''
Write-C ('  ' + ('═' * 60)) 'Glow'
Write-C '  GESAMTZUSTAND   ' 'Text' -NoNewline
Write-C ('{0}  ({1}/100)' -f $health.ToUpper(), $score) $HealthColor[$health]
Write-C ('  {0} kritisch · {1} Warnungen · {2} Hinweise · Laufzeit {3:N0} s' -f $crit, $warn, $info, $dur.TotalSeconds) 'Dim'
Write-Host ''
Write-C '  WAHRSCHEINLICHSTE URSACHEN' 'Neon'
if ($causes.Count) {
    $n = 0
    foreach ($c in $causes) {
        $n++
        Write-C ('   {0}. ' -f $n) 'Neon' -NoNewline
        Write-C $c.Ursache $StatusColor[$c.Status]
        if ($c.Empfehlung) { Write-Wrapped ('» ' + $c.Empfehlung) 'Dim' 6 }
    }
} else {
    Write-Wrapped 'Keine eindeutige Bremse gefunden. Messung wiederholen, während der PC gerade langsam ist – bei zeitweisen Hängern länger messen, z. B. -Sekunden 180.' 'Good' 3
}
Write-Host ''
if ($htmlPath) {
    Write-C '  Bericht: ' 'Dim' -NoNewline
    Write-C $htmlPath 'Info'
}
Write-C '  Es wurde nichts verändert – das Skript hat nur gelesen.' 'Dim'
Write-Host ''
if ($htmlPath -and -not $NoOpen) { try { Start-Process -FilePath $htmlPath } catch { } }
#endregion
