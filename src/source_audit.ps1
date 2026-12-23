[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

function Format-AuditValue([string]$Value) {
    $Value = ($Value -replace '[\x00-\x1F\x7F]', ' ').Trim()
    if (-not $Value) { return '无' }
    if ($Value.Length -gt 350) { return $Value.Substring(0, 350) + '…' }
    return $Value
}

function ConvertTo-LocalPath([string]$Value) {
    if (-not $Value) { return '' }
    $Value = [Environment]::ExpandEnvironmentVariables($Value.Trim().Trim('"'))
    if ($Value.StartsWith('\\?\')) { $Value = $Value.Substring(4) }
    if ($Value -notmatch '^[a-zA-Z]:[/\\]') { return '' }
    try { return [IO.Path]::GetFullPath($Value) }
    catch { return '' }
}

function Get-CommandExePath([string]$Command) {
    $Command = $Command.Trim()
    if ($Command -match '^"([^"\r\n]+)"(?:[\s,]|$)') {
        return ConvertTo-LocalPath $Matches[1]
    }
    if ($Command -match '^([^\r\n]*?\.exe)(?:[\s,]|$)') {
        return ConvertTo-LocalPath $Matches[1]
    }
    return ''
}

function Get-StartupMatch([string]$Executable, [string]$Arguments, [switch]$CommandLine) {
    if ($CommandLine) {
        $Arguments = $Executable
        $Executable = Get-CommandExePath $Executable
    }
    if ($Executable -and (ConvertTo-LocalPath $Executable) -in $startupTargets) { return '目标路径' }
    if (-not $Arguments) { return '' }
    $tokens = [regex]::Matches($Arguments, '(?<!\S)(?:"([^"\r\n]+)"|''([^''\r\n]+)''|([^\s"'']+))(?=\s|$)')
    foreach ($token in $tokens) {
        $value = ($token.Groups | Select-Object -Skip 1 | Where-Object Success).Value
        if ((ConvertTo-LocalPath $value) -in $startupTargets) { return '参数中出现目标路径' }
    }
    return ''
}

function Get-StartupFolderMatches([string]$Folder, [string]$Label) {
    $local = ConvertTo-LocalPath $Folder
    if (-not $local) { return }
    $drive = New-Object System.IO.DriveInfo([IO.Path]::GetPathRoot($local))
    if ($drive.DriveType -ne [IO.DriveType]::Fixed) { return }
    $directory = Get-Item -LiteralPath $local
    if ($directory.Attributes -band [IO.FileAttributes]::ReparsePoint) { return }
    $shell = $null
    try {
        foreach ($item in (Get-ChildItem -LiteralPath $local -File | Select-Object -First 200)) {
            if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { continue }
            if ($item.FullName -in $startupTargets) {
                "启动文件夹（$Label）  $(Format-AuditValue $item.Name) [目标路径]"
            } elseif ($item.Extension -eq '.lnk') {
                if (-not $shell) { $shell = New-Object -ComObject WScript.Shell }
                $link = $shell.CreateShortcut($item.FullName)
                try {
                    $match = Get-StartupMatch $link.TargetPath $link.Arguments
                    if ($match) { "启动文件夹（$Label）  $(Format-AuditValue $item.Name) [$match]" }
                } finally { $null = [Runtime.InteropServices.Marshal]::ReleaseComObject($link) }
            }
        }
    } finally { if ($shell) { $null = [Runtime.InteropServices.Marshal]::ReleaseComObject($shell) } }
}

$path = ConvertTo-LocalPath $env:CDX_POPUP_AUDIT_EXE
if (-not $path) {
    '需要目标程序的本地完整路径。'
    exit 2
}

try {
    $drive = New-Object System.IO.DriveInfo([IO.Path]::GetPathRoot($path))
    if ($drive.DriveType -eq [IO.DriveType]::Network) {
        '目标位于网络驱动器。此检查仅打开本地文件。'
        exit 2
    }
    $file = Get-Item -LiteralPath $path
    if ($file.PSIsContainer) { throw 'Expected a file' }
    $path = $file.FullName
} catch {
    '无法读取目标文件。它可能已移动、被删除，或当前账号没有读取权限。'
    exit 2
}

'【文件信息】'
"路径  $path"
"大小  $($file.Length) 字节"
"文件创建时间  $($file.CreationTime.ToString('yyyy-MM-dd HH:mm:ss zzz'))"
"最近修改时间  $($file.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss zzz'))"
$version = $file.VersionInfo
"产品名称  $(Format-AuditValue $version.ProductName)"
"文件描述  $(Format-AuditValue $version.FileDescription)"
"文件声明的公司  $(Format-AuditValue $version.CompanyName)"
"文件版本  $(Format-AuditValue $version.FileVersion)"
try {
    $hash = Get-FileHash -LiteralPath $path -Algorithm SHA256
    "SHA-256  $($hash.Hash)"
} catch { 'SHA-256  读取失败' }
try {
    $signature = Get-AuthenticodeSignature -LiteralPath $path
    "Windows 数字签名状态  $($signature.Status)"
    if ($signature.SignerCertificate) {
        "签名证书主体  $(Format-AuditValue $signature.SignerCertificate.Subject)"
    }
} catch { 'Windows 数字签名状态  读取失败' }

try {
    $zone = Get-Content -LiteralPath $path -Stream Zone.Identifier -TotalCount 16
    foreach ($line in $zone) {
        if ($line -match '^ZoneId=(\d+)$') {
            "下载区域标记  ZoneId=$($Matches[1])"
            break
        }
    }
} catch { '下载区域标记  未读取到' }

$targetPid = [uint32]0
$startupTargets = @($path)
$scriptHost = $file.Name -match '^(?:pythonw?|pypyw?|pyw?|pwsh)(?:[0-9]+(?:[._][0-9]+)*)?\.exe$' -or $file.Name -eq 'powershell.exe'
$sharedHost = $scriptHost -or $file.Name -in @('cmd.exe', 'wscript.exe', 'cscript.exe', 'mshta.exe', 'rundll32.exe', 'svchost.exe')
if ([uint32]::TryParse($env:CDX_POPUP_AUDIT_PID, [ref]$targetPid) -and $targetPid -gt 0) {
    ''
    '【运行实例】'
    try {
        $process = Get-CimInstance -ClassName Win32_Process -Filter "ProcessId = $targetPid" `
            -Property ProcessId, ExecutablePath, ParentProcessId, CommandLine -OperationTimeoutSec 4
        if (-not $process -or (ConvertTo-LocalPath $process.ExecutablePath) -ne $path) {
            '该运行实例已退出，或当前账号看不到同一可执行文件的进程详情。'
        } else {
            "当前 PID  $targetPid"
            "系统记录的父进程 PID  $($process.ParentProcessId)"
            if ($scriptHost) {
                '上面的文件签名属于解释器，脚本或模块需要单独核对。'
                $scriptPattern = '(?i)(?:"([a-z]:[/\\][^"\r\n]+\.(?:pyw?|ps1))"|(?<!\S)([a-z]:[/\\][^\s"]+\.(?:pyw?|ps1))(?=\s|$))'
                if ($process.CommandLine -match $scriptPattern) {
                    $scriptPath = $Matches[1]
                    if (-not $scriptPath) { $scriptPath = $Matches[2] }
                    "命令中的脚本路径线索  $(Format-AuditValue $scriptPath)"
                    $localScript = ConvertTo-LocalPath $scriptPath
                    if ($localScript) { $startupTargets += $localScript }
                } else { '未从该实例的命令中识别到脚本完整路径。' }
            }
        }
    } catch { '当前账号无法完成该运行实例的读取。' }
}

''
'【启动与安装登记】'
if ($sharedHost) { '解释器或通用组件的匹配也可能属于其他程序，请结合脚本路径核对。' }
$runMatches = @()
$installMatches = @()
$registryIncomplete = $false
$regVersion = 'Software\Microsoft\Windows\CurrentVersion'
$views = @([Microsoft.Win32.RegistryView]::Registry32)
if ([Environment]::Is64BitOperatingSystem) { $views += [Microsoft.Win32.RegistryView]::Registry64 }
foreach ($hive in @([Microsoft.Win32.RegistryHive]::CurrentUser, [Microsoft.Win32.RegistryHive]::LocalMachine)) {
    foreach ($view in $views) {
        $root = $null
        try {
            $root = [Microsoft.Win32.RegistryKey]::OpenBaseKey($hive, $view)
            foreach ($keyName in @('Run', 'RunOnce')) {
                $key = $root.OpenSubKey("$regVersion\$keyName")
                if (-not $key) { continue }
                try {
                    foreach ($name in $key.GetValueNames()) {
                        $match = Get-StartupMatch ([string]$key.GetValue($name)) -CommandLine
                        if ($match) { $runMatches += "注册表 $hive\$keyName  $(Format-AuditValue $name) [$match]" }
                    }
                } finally { $key.Dispose() }
            }
            $uninstall = $root.OpenSubKey("$regVersion\Uninstall")
            if (-not $uninstall) { continue }
            try {
                $subkeys = $uninstall.GetSubKeyNames()
                if ($subkeys.Length -gt 1000) { $registryIncomplete = $true }
                foreach ($name in ($subkeys | Select-Object -First 1000)) {
                    $entry = $uninstall.OpenSubKey($name)
                    if (-not $entry) { continue }
                    try {
                        $location = ConvertTo-LocalPath ([string]$entry.GetValue('InstallLocation'))
                        $displayName = [string]$entry.GetValue('DisplayName')
                        $display = Format-AuditValue $displayName
                        $displayIcon = Get-CommandExePath ([string]$entry.GetValue('DisplayIcon'))
                        if ($displayIcon -eq $path) {
                            $installMatches += "安装登记的图标指向该文件  $display"
                        } elseif ($displayName -and $location.TrimEnd('\').Length -gt 2 -and
                            $path.StartsWith($location.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) {
                            $installMatches += "安装登记的目录包含该文件  $display"
                        }
                    } finally { $entry.Dispose() }
                }
            } finally { $uninstall.Dispose() }
        } catch { $registryIncomplete = $true }
        finally { if ($root) { $root.Dispose() } }
    }
}
if ($runMatches.Count) { $runMatches | Sort-Object -Unique | Select-Object -First 12 }
else { '注册表 Run / RunOnce  未找到匹配' }
if ($installMatches.Count) { $installMatches | Sort-Object -Unique | Select-Object -First 12 }
else { '安装登记  未找到匹配的安装目录或图标' }
if ($registryIncomplete) { '部分注册表范围因权限限制或条目数量较多，未完成检查。' }

try {
    $taskMatches = @(Get-ScheduledTask | ForEach-Object {
        $task = $_
        foreach ($action in $task.Actions) {
            $match = Get-StartupMatch $action.Execute $action.Arguments
            if ($match) {
                "计划任务动作  $(Format-AuditValue ($task.TaskPath + $task.TaskName))  [$($task.State) · $match]"
                break
            }
        }
    } | Select-Object -First 12)
    if ($taskMatches.Count) { $taskMatches }
    else { '计划任务  未找到匹配的可见动作' }
} catch { '计划任务  当前账号无法完成读取' }

try {
    $serviceMatches = @(Get-CimInstance -ClassName Win32_Service -Property Name, PathName, StartMode, State -OperationTimeoutSec 4 |
        ForEach-Object {
            $match = Get-StartupMatch $_.PathName -CommandLine
            if ($match) { "Windows 服务  $(Format-AuditValue $_.Name)  [$($_.StartMode) / $($_.State) · $match]" }
        } | Select-Object -First 12)
    if ($serviceMatches.Count) { $serviceMatches }
    else { 'Windows 服务  未找到匹配' }
} catch { 'Windows 服务  当前账号无法完成读取' }

foreach ($scope in @('Startup', 'CommonStartup')) {
    $label = if ($scope -eq 'Startup') { '当前用户' } else { '所有用户' }
    try {
        $folder = [Environment]::GetFolderPath($scope)
        $links = @(Get-StartupFolderMatches $folder $label | Select-Object -First 12)
        if ($links.Count) { $links }
        else { "启动文件夹（$label）  未找到可读取的匹配" }
    } catch { "启动文件夹（$label）  当前账号无法完成读取" }
}

''
'【PowerShell 事件记录】'
'检查最近 30 天每个日志最新 500 条 4104 事件，仅显示包含该文件完整路径的时间与记录号。'
$since = (Get-Date).AddDays(-30)
$escapedPath = [regex]::Escape($path)
$eventPattern = '(?i)(?<![\w:\\])' + $escapedPath + '(?=$|[\s"''`;,)\]])'
foreach ($log in @('Microsoft-Windows-PowerShell/Operational', 'PowerShellCore/Operational')) {
    try {
        $records = @(Get-WinEvent -FilterHashtable @{LogName = $log; Id = 4104; StartTime = $since} -MaxEvents 500)
        $matchingRecords = @($records | Where-Object {
            $_.Properties.Count -gt 2 -and ([string]$_.Properties[2].Value).Replace('/', '\') -match $eventPattern
        } | Select-Object -First 8)
        if ($matchingRecords.Count) {
            foreach ($event in $matchingRecords) {
                "$log  $($event.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss zzz'))  记录号 $($event.RecordId)"
            }
        } else { "$log  在已读取的事件中未匹配到该完整路径" }
    } catch {
        if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') {
            "$log  该时间范围内未读取到 4104 事件"
        } else { "$log  日志不存在或当前账号无法完成读取" }
    }
}

''
'文件时间、签名和目录能帮助核对来源。4104 中出现路径只说明相关脚本提到了该文件，单凭这些线索无法确认是谁安装的。'
'如果没有匹配记录，也可能是日志未启用、已轮换，或当时使用了下载器路径或相对路径。'
