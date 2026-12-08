@echo off
chcp 65001 >nul 2>&1
title OPİFEX LINK GUARD
node "%~dp0opifex_link_guard.js" %*
pause
