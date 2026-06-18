@echo off
REM ===================================================================
REM  CTPA v3.0 - one-time build of a standalone Windows executable.
REM  Double-click this file. It installs PyInstaller if needed, then
REM  produces  dist\CTPA.exe  which you can run with no Python.
REM ===================================================================

echo.
echo  Building CTPA.exe ...
echo.

REM Use the Python launcher if present, else fall back to python.
where py >nul 2>nul
if %ERRORLEVEL%==0 (
    set PYEXE=py
) else (
    set PYEXE=python
)

%PYEXE% -m pip install --upgrade pyinstaller
if %ERRORLEVEL% neq 0 (
    echo.
    echo  ERROR: could not install PyInstaller. Is Python installed and on PATH?
    pause
    exit /b 1
)

%PYEXE% -m PyInstaller --noconfirm ctpa.spec
if %ERRORLEVEL% neq 0 (
    echo.
    echo  ERROR: build failed. See messages above.
    pause
    exit /b 1
)

echo.
echo  ===================================================================
echo   Done.  Your app is:   dist\CTPA.exe
echo   Double-click it any time to launch the tool. No Python needed.
echo  ===================================================================
echo.
pause
