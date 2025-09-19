@echo off
REM zkA3 Implementation Build Script for Windows

if "%1"=="build" goto build
if "%1"=="run" goto run
if "%1"=="test" goto test
if "%1"=="clean" goto clean
if "%1"=="deps" goto deps
if "%1"=="fmt" goto fmt
if "%1"=="help" goto help

:help
echo Available commands:
echo   build     - Build the application
echo   run       - Build and run the application
echo   test      - Run tests
echo   clean     - Clean build artifacts
echo   deps      - Install dependencies
echo   fmt       - Format code
echo   help      - Show this help message
goto end

:build
echo Building zkA3...
if not exist bin mkdir bin
go build -o bin\zka3.exe .\cmd\zka3
echo Build complete: bin\zka3.exe
goto end

:run
call :build
echo Running zkA3...
bin\zka3.exe
goto end

:test
echo Running tests...
go test -v .\...
goto end

:clean
echo Cleaning...
go clean
if exist bin rmdir /s /q bin
if exist coverage.out del coverage.out
if exist coverage.html del coverage.html
echo Clean complete
goto end

:deps
echo Installing dependencies...
go mod download
go mod tidy
echo Dependencies installed
goto end

:fmt
echo Formatting code...
go fmt .\...
echo Code formatted
goto end

:end