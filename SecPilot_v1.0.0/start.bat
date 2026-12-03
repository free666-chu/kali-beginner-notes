@echo off
chcp 65001 >nul
cd /d "%~dp0"
echo.
echo   SecPilot 安测台正在启动...
echo.
where python >nul 2>nul
if errorlevel 1 (
  where py >nul 2>nul
  if errorlevel 1 (
    echo 未找到 Python。请安装 Python 3.8+，安装时勾选 "Add Python to PATH"。
    pause
    exit /b 1
  )
  py -3 app.py %*
) else (
  python app.py %*
)
if errorlevel 1 (
  echo.
  echo 启动失败：请确认已安装 Python 3.8+ 并勾选 Add to PATH。
  pause
)
