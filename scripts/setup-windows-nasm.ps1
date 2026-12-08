# AWS-LC's native Windows build needs NASM in both test and release jobs.
$ErrorActionPreference = 'Stop'
$nasm = Get-Command nasm.exe -CommandType Application -ErrorAction SilentlyContinue |
    Select-Object -First 1 -ExpandProperty Source
if (-not $nasm) {
    choco install nasm -y --no-progress
    if ($LASTEXITCODE -notin @(0, 1641, 3010)) {
        throw "Chocolatey could not install NASM (exit $LASTEXITCODE)"
    }
    $nasm = Get-ChildItem -Path "$env:ProgramFiles\NASM", "$env:ChocolateyInstall\lib\nasm" -Filter nasm.exe -Recurse -ErrorAction SilentlyContinue |
        Select-Object -First 1 -ExpandProperty FullName
}
if (-not $nasm) {
    throw 'nasm.exe could not be located'
}
Split-Path -Parent $nasm | Out-File -FilePath $env:GITHUB_PATH -Encoding utf8 -Append
& $nasm -v
exit $LASTEXITCODE
