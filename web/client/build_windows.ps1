$ErrorActionPreference = 'Stop'
$clientRoot = $PSScriptRoot
$webRoot = Split-Path $clientRoot -Parent
$buildRoot = Join-Path $env:TEMP 'aidefender-desktop-build'
python -m PyInstaller --noconfirm --clean --onefile --windowed --name AIDefender-Upload --paths (Join-Path $webRoot 'Vue/public') --distpath (Join-Path $webRoot 'Vue/public/downloads') --workpath (Join-Path $buildRoot 'work') --specpath $buildRoot --exclude-module numpy --exclude-module pandas --exclude-module matplotlib --exclude-module scipy --exclude-module torch --exclude-module IPython --exclude-module pytest (Join-Path $clientRoot 'aidefender_desktop.py')
if ($LASTEXITCODE -ne 0) { throw 'Windows client build failed' }
