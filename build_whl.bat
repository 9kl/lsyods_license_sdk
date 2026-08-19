@echo off
setlocal

echo ====================================
echo   LSY ODS License SDK wheel build
echo ====================================
echo.

where uv >nul 2>nul
if errorlevel 1 (
    echo [ERROR] uv is not installed or is not available in PATH.
    exit /b 1
)

uv lock --check
if errorlevel 1 (
    echo [ERROR] uv.lock is missing or out of date. Run: uv lock
    exit /b 1
)

if exist "dist\*.whl" del /q "dist\*.whl"
uv build --wheel
if errorlevel 1 (
    echo [ERROR] Wheel build failed.
    exit /b 1
)

echo [OK] Output: dist\
dir /b "dist\*.whl" 2>nul
endlocal
