@echo off
setlocal
title Push to GitHub - stopem
cd /d "%~dp0"

set "REPO_URL=https://github.com/hhuijk-hhuijkcom/stopem.git"
set "BRANCH=main"
set "MSG=%*"
if defined MSG set "MSG=%MSG:"=%"
if not defined MSG set "MSG=update: %DATE% %TIME%"

echo ============================================
echo   One-click push  %REPO_URL%
echo   Branch : %BRANCH%
echo   Message: %MSG%
echo ============================================
echo.

echo [1/6] Checking git...
where git >nul 2>nul
if errorlevel 1 goto no_git

echo [2/6] Checking repository...
if not exist ".git" (
    git init
    git remote add origin "%REPO_URL%"
)
git remote get-url origin >nul 2>nul
if errorlevel 1 (
    git remote add origin "%REPO_URL%"
) else (
    git remote set-url origin "%REPO_URL%"
)

git config user.name >nul 2>nul
if errorlevel 1 git config user.name "hhuijk-hhuijkcom"
git config user.email >nul 2>nul
if errorlevel 1 git config user.email "hhuijk-hhuijkcom@users.noreply.github.com"

echo [3/6] Checking branch...
for /f "delims=" %%b in ('git rev-parse --abbrev-ref HEAD 2^>nul') do set "CUR=%%b"
if not defined CUR goto new_repo
if /i not "%CUR%"=="%BRANCH%" git branch -M %BRANCH%
goto stage

:new_repo
git checkout -b %BRANCH%

:stage
echo [4/6] Staging changes...
git add -A
git diff --cached --quiet
if errorlevel 1 (
    git commit -m "%MSG%"
) else (
    echo       Nothing new to commit.
)

echo [5/6] Pushing to origin/%BRANCH% ...
git push -u origin %BRANCH%
if not errorlevel 1 goto pushed

echo.
echo       Rejected: remote has newer commits. Rebasing then retrying...
git pull --rebase origin %BRANCH%
if errorlevel 1 goto rebase_failed

git push -u origin %BRANCH%
if errorlevel 1 goto push_failed

:pushed

echo [6/6] Done. Opening repository page...
start "" "https://github.com/hhuijk-hhuijkcom/stopem"
echo.
echo ============================================
echo   SUCCESS - code is now on GitHub.
echo ============================================
goto end

:no_git
echo.
echo [ERROR] git is not installed or not in PATH.
echo         Install it from https://git-scm.com/download/win and run again.
set "RC=1"
goto end

:rebase_failed
echo.
echo [ERROR] Auto-rebase stopped: the two sides edited the same lines.
echo         Run:  git status            (see conflicted files)
echo         Fix the files, then:  git add ^<file^>  and  git rebase --continue
echo         Give up and restore:  git rebase --abort
set "RC=1"
goto end

:push_failed
echo.
echo [ERROR] Push failed. Common causes:
echo   1. Not logged in:      git config --global credential.helper manager
echo   2. No write permission for this GitHub account.
echo   3. Branch is protected: push to a new branch instead.
set "RC=1"
goto end

:end
echo.
echo %cmdcmdline% | find /i "%~nx0" >nul && pause
exit /b %RC%

