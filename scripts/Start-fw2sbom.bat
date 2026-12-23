@echo off
setlocal
rem cmd.exe loses its place in a batch file that holds UTF-8 text and runs the
rem tail of a line as a command. So the messages sit below the last "exit",
rem where cmd never executes them, and are read as data by :say.
chcp 65001 >nul
title fw2sbom - Firmware SBOM Generator

if exist "%~dp0app\python.exe" goto portable
if exist "%~dp0..\service.py" goto source
call :say ZIP
goto hold

:portable
call :say RUN
"%~dp0app\python.exe" "%~dp0app\service.py"
call :say END
goto hold

:source
where py >nul 2>nul
if errorlevel 1 goto nopython
echo   Running from the source code with the Python installed on this PC.
echo.
py -3 "%~dp0..\service.py"
call :say END
goto hold

:nopython
call :say SRC
goto hold

:say
for /f "tokens=1* delims=|" %%a in ('findstr /b /c:"::%1|" "%~f0"') do echo(%%b
exit /b

:hold
call :say KEY
pause >nul
exit /b

::RUN| 
::RUN|  fw2sbom 啟動中,瀏覽器會自動開啟。
::RUN|  使用期間請不要關閉這個視窗;用完直接關閉即可。
::RUN| 
::RUN|  Starting. Your browser will open by itself.
::RUN|  Keep this window open while you work; close it when you are done.
::RUN| 
::SRC| 
::SRC|  你下載的是「原始碼」,不是可以直接執行的套件。
::SRC|  請到下載頁按「下載 Windows 版」:
::SRC| 
::SRC|  This is the source code, not the ready-to-run package.
::SRC|  Please use the Windows download on this page instead:
::SRC| 
::SRC|      https://nortonyuen-oss.github.io/ONECRA-FirmwareToSBOM/
::SRC| 
::ZIP| 
::ZIP|  請先解壓縮,再執行。
::ZIP|  在 zip 檔上按右鍵,選「解壓縮全部」,然後在解壓出來的資料夾裡
::ZIP|  雙擊 Start-fw2sbom.bat。
::ZIP| 
::ZIP|  Please extract the zip first: right-click it, choose "Extract All",
::ZIP|  then double-click Start-fw2sbom.bat in the extracted folder.
::ZIP| 
::END| 
::END|  服務已停止。 The service has stopped.
::KEY|  按任意鍵關閉視窗 / Press any key to close
