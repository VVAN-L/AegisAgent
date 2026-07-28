@echo off
setlocal

set "RUNNER_IMAGE=aegisagent-nixpacks-runner:alpine3.20"
set "SCRIPT_DIR=%~dp0"
set "SCRIPT_DIR=%SCRIPT_DIR:~0,-1%"
set "BINARY=%USERPROFILE%\.nixpacks\bin\linux-musl\nixpacks"

if not exist "%BINARY%" (
  echo nixpacks Linux binary was not found at "%BINARY%" 1>&2
  exit /b 1
)

docker image inspect "%RUNNER_IMAGE%" >nul 2>nul
if errorlevel 1 (
  docker build --pull=false -t "%RUNNER_IMAGE%" -f "%SCRIPT_DIR%\nixpacks-runner.Dockerfile" "%SCRIPT_DIR%"
  if errorlevel 1 exit /b %ERRORLEVEL%
)

if /I "%1"=="plan" (
  docker run --rm -v "%BINARY%:/usr/local/bin/nixpacks:ro" -v "%cd%:/app" -w /app "%RUNNER_IMAGE%" /usr/local/bin/nixpacks plan /app
  exit /b %ERRORLEVEL%
) else (
  docker run --rm -e DOCKER_BUILDKIT=0 -v "%BINARY%:/usr/local/bin/nixpacks:ro" -v "%cd%:/app" -v /var/run/docker.sock:/var/run/docker.sock -w /app "%RUNNER_IMAGE%" /usr/local/bin/nixpacks %*
  exit /b %ERRORLEVEL%
)
