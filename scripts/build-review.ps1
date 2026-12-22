# Run in a child PowerShell process. Only this process gets the GNU tools on PATH.
$ErrorActionPreference = 'Stop'
$toolchain = 'stable-x86_64-pc-windows-gnu'
$root = Join-Path $env:LOCALAPPDATA 'MekikiBuild'
$llvm = Join-Path $root 'llvm-mingw-20261215-ucrt-x86_64\bin'
$sysroot = rustup run $toolchain rustc --print sysroot
$gnu = Join-Path $sysroot 'lib\rustlib\x86_64-pc-windows-gnu\bin\self-contained'
foreach ($tool in @("$llvm\clang.exe","$llvm\llvm-ar.exe","$llvm\llvm-dlltool.exe")) {
    if (!(Test-Path -LiteralPath $tool)) { throw "Missing tool $tool" }
}
$env:Path = "$gnu;$llvm;$env:Path"
$env:CARGO_TARGET_DIR = Join-Path $root 'target'
$env:CC = 'clang'
$env:AR = 'llvm-ar'
$env:RUSTFLAGS = '-C link-self-contained=yes -C dlltool=llvm-dlltool.exe -C linker=rust-lld -C linker-flavor=ld.lld -C strip=debuginfo'
Set-Location (Join-Path $PSScriptRoot '..')
foreach ($action in @('build','test')) {
    rustup run $toolchain cargo $action --locked --offline -j 4
    if ($LASTEXITCODE) { exit $LASTEXITCODE }
}
