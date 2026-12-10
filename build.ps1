# Builds loonie (Release, x64) with CMake and the Visual Studio toolchain.
# Finds Visual Studio via vswhere and uses the CMake bundled with it when
# CMake is not on PATH. Nothing is downloaded or installed. The Visual Studio
# generator is used, so importing the MSVC environment is not required:
# msbuild configures the compiler itself for every project it builds.

$ErrorActionPreference = 'Stop'

function Fail($message) {
    Write-Error $message
    exit 1
}

if ($env:OS -ne 'Windows_NT') {
    Fail "loonie builds for Windows only."
}

# Visual Studio's installer ships vswhere; missing vswhere means no VS.
$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
if (-not (Test-Path $vswhere)) {
    Fail @'
vswhere.exe was not found, so Visual Studio 2022 or Build Tools 2022 does
not appear to be installed. Install either with the "Desktop development
with C++" workload (MSVC x64 compiler and a Windows SDK), then re-run.
'@
}

# The component requirement is the MSVC x86/x64 compiler; the Windows SDK
# ships with the same workload.
$vsPath = & $vswhere -latest -products * `
    -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 `
    -property installationPath
if (-not $vsPath) {
    Fail @'
No Visual Studio instance with the MSVC x64 compiler was found. Install
Visual Studio 2022 or Build Tools 2022 with the "Desktop development with
C++" workload, then re-run.
'@
}

function FindCMake {
    $onPath = Get-Command cmake -ErrorAction SilentlyContinue
    if ($onPath) { return $onPath.Source }

    $candidates = @(
        (Join-Path $vsPath 'Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe'),
        (Join-Path $env:ProgramFiles 'CMake\bin\cmake.exe')
    )
    foreach ($candidate in $candidates) {
        if (Test-Path $candidate) { return $candidate }
    }
    return $null
}

$cmake = FindCMake
if (-not $cmake) {
    Fail @'
CMake was not found on PATH and the CMake bundled with Visual Studio was
not located. Install CMake 3.21 or later and add it to PATH, then re-run.
'@
}

$versionLine = (& $cmake --version) | Select-Object -First 1
if ($versionLine -notmatch 'cmake version (\d+)\.(\d+)') {
    Fail "Could not determine the CMake version ('$versionLine')."
}
$cmakeMajor = [int]$Matches[1]
$cmakeMinor = [int]$Matches[2]
if ($cmakeMajor -lt 3 -or ($cmakeMajor -eq 3 -and $cmakeMinor -lt 21)) {
    Fail ("CMake {0}.{1} was found, but loonie requires 3.21 or later." -f $cmakeMajor, $cmakeMinor)
}

$source = $PSScriptRoot
$build = Join-Path $source 'build'

& $cmake -S $source -B $build -A x64
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

& $cmake --build $build --config Release
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$exe = Join-Path $build 'bin\Release\loonie.exe'
if (-not (Test-Path $exe)) {
    Fail "The build reported success, but $exe does not exist."
}
Write-Host "Built: $exe"
