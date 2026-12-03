# SecPilot 安测台启动脚本
Set-Location $PSScriptRoot
python app.py @args
if ($LASTEXITCODE -ne 0) { Read-Host "启动失败，按 Enter 退出" }
