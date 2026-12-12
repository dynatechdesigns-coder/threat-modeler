@echo off
REM DynaTech Guardian CLI launcher for Windows PowerShell and cmd.exe.
REM Runs the local-first scanner without changing execution policies.
node "%~dp0guardian.mjs" %*
