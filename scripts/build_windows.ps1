# Builds, tests and packages with Visual Studio. Run it anywhere on Windows, no developer prompt
# needed; CMake comes with Visual Studio.
#
#   powershell -ExecutionPolicy Bypass -File scripts\build_windows.ps1 [-VS 2022|2026] [-Test] [-Package] [-Jobs 8]
#              [-Qt C:\Qt\6.8.3\msvc2022_64]     default: the newest one in C:\Qt. "none": without the interface
param([ValidateSet("2022", "2026")][string]$VS = "2022", [switch]$Test, [switch]$Package, [int]$Jobs = [Environment]::ProcessorCount, [string]$Qt)
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"  # it does not work over SSH
Set-Location (Split-Path $PSScriptRoot)
$range = @{ "2022" = "[17,18)"; "2026" = "[18,19)" }[$VS]
$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
$dir = & $vswhere -version $range -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath | Select-Object -First 1
if (-not $dir) { throw "Visual Studio $VS with the C++ tools is not installed" }
$bin = "$dir\Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin"
if (-not (Test-Path "$bin\cmake.exe")) { throw "The CMake component of Visual Studio $VS is not installed" }

function Run([string]$exe) {
  & $exe @args
  if ($LASTEXITCODE) { throw "$(Split-Path -Leaf $exe) failed with code $LASTEXITCODE" }
}
if (-not $Qt) {
  $Qt = Get-ChildItem "C:\Qt\6.*\msvc*_64" -Directory -ErrorAction SilentlyContinue | Sort-Object { [version]$_.Parent.Name } | Select-Object -Last 1 -ExpandProperty FullName
  if (-not $Qt) { throw "Qt 6 for MSVC was not found in C:\Qt. Use -Qt <folder>, or -Qt none to build without the interface" }
}
if ($Qt -eq "none") { Run "$bin\cmake.exe" --preset "vs$VS" -DRELAY_BUILD_UI=OFF }
else { Run "$bin\cmake.exe" --preset "vs$VS" -DRELAY_BUILD_UI=ON "-DCMAKE_PREFIX_PATH=$Qt" }
Run "$bin\cmake.exe" --build --preset "vs$VS" --parallel $Jobs "--" "/p:CL_MPCount=$Jobs" /nologo /v:minimal
if ($Test) { Run "$bin\ctest.exe" --preset "vs$VS" -j 4 }
if ($Package) {
  $version = (Select-String -Path CMakeLists.txt -Pattern '^project\(.* VERSION ([0-9.]+)').Matches[0].Groups[1].Value
  $name = "camera-relayer-$version-win64"
  $stage = "dist\vs$VS\$name"
  if (Test-Path $stage) { Remove-Item -Recurse -Force $stage }
  Run "$bin\cmake.exe" --install "build-vs$VS" --config Release --prefix $stage
  if ($Qt -ne "none") {
    Run "$Qt\bin\windeployqt.exe" --release --no-translations --no-system-d3d-compiler --no-opengl-sw --no-compiler-runtime --skip-plugin-types "generic,imageformats,iconengines" --verbose 0 "$stage\bin\camera-relayer-ui.exe"
  }
  # Not Compress-Archive: it writes backslashes, which other systems do not take for folders.
  Run tar.exe -a -c -f "dist\vs$VS\$name.zip" -C "dist\vs$VS" $name
  Write-Output "dist\vs$VS\$name.zip"
}
