@echo off
rem Double-click to start the VulnScan GUI. It opens in your browser; close this window to stop it.
cd /d "%~dp0"
title VulnScan
py -m vulnscan.web %*
if errorlevel 1 pause
