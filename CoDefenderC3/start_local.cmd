@echo off
setlocal EnableExtensions DisableDelayedExpansion

if /I "%~1"=="--help" goto help
if not "%~1"=="" (
    echo [local] ERROR: unrecognized argument. Use --help. 1>&2
    exit /b 2
)

pushd "%~dp0" || exit /b 1
if not defined CODEFENDER_PYEXE if exist ".venv\Scripts\python.exe" set "CODEFENDER_PYEXE=%CD%\.venv\Scripts\python.exe"
if not defined CODEFENDER_PYEXE set "CODEFENDER_PYEXE=python"
if not defined CODEFENDER_MODEL_PATH set "CODEFENDER_MODEL_PATH=%CD%\published_model\trained_models_runtime.pkl"
REM Local verification may use the current uncertified bundle and a different torch build.
if not defined CODEFENDER_ALLOW_UNCERTIFIED_ARTIFACT set "CODEFENDER_ALLOW_UNCERTIFIED_ARTIFACT=1"
if not defined CODEFENDER_ALLOW_RUNTIME_MISMATCH set "CODEFENDER_ALLOW_RUNTIME_MISMATCH=1"
if not defined CODEFENDER_PRODUCTION_SIGNATURE_DIR set "CODEFENDER_PRODUCTION_SIGNATURE_DIR=%CD%\signatures"
REM The seed location cannot overlap the initialized runtime volume.
set "CODEFENDER_HASH_DB_DIR=%CD%\signature-seeds"
set "CODEFENDER_HASH_DB_ENABLED=1"
set "CODEFENDER_FUZZY_DB_ENABLED=1"
set "CODEFENDER_REQUIRE_HASH_DB=1"
set "CODEFENDER_REQUIRE_ALLOWLIST=1"
set "CODEFENDER_MODEL_DEVICE=cpu"
set "CODEFENDER_MALGRAPH_DEVICE=cpu"
set "CUDA_VISIBLE_DEVICES=-1"
if not defined CODEFENDER_PORT set "CODEFENDER_PORT=%CODEFENDER_PRODUCTION_PORT%"
if not defined CODEFENDER_PORT set "CODEFENDER_PORT=18001"
if not defined CODEFENDER_DISASM_BACKEND set "CODEFENDER_DISASM_BACKEND=smda"
set "CODEFENDER_ENV=prod"
set "CODEFENDER_RUNTIME_CFG_DISABLE=1"
set "CODEFENDER_PRODUCTION_HOST=127.0.0.1"
set "CODEFENDER_PRODUCTION_PORT=%CODEFENDER_PORT%"
set "PYTHONIOENCODING=utf-8"

if not exist "%CODEFENDER_PRODUCTION_SIGNATURE_DIR%\catalog.sqlite3" goto missing_signatures
if not exist "%CODEFENDER_PRODUCTION_SIGNATURE_DIR%\versions\." goto missing_signatures
if not exist "%CODEFENDER_PRODUCTION_SIGNATURE_DIR%\jobs\." goto missing_signatures

"%CODEFENDER_PYEXE%" --version >nul 2>&1
if errorlevel 1 (
    echo [local] ERROR: Python not found. Activate your environment or set CODEFENDER_PYEXE. 1>&2
    popd
    exit /b 1
)
if not exist "%CODEFENDER_MODEL_PATH%" (
    echo [local] ERROR: model file not found: "%CODEFENDER_MODEL_PATH%" 1>&2
    echo [local] Put trained_models_runtime.pkl in published_model\ or set CODEFENDER_MODEL_PATH. 1>&2
    popd
    exit /b 1
)

"%CODEFENDER_PYEXE%" -u -m uvicorn engine.app:app --host 127.0.0.1 --port "%CODEFENDER_PORT%" --workers 1
set "EXIT_CODE=%ERRORLEVEL%"
popd
exit /b %EXIT_CODE%

:missing_signatures
echo [local] ERROR: initialized signature volume required: "%CODEFENDER_PRODUCTION_SIGNATURE_DIR%" 1>&2
echo [local] Expected catalog.sqlite3, versions/, and jobs/. A seed directory is not a runtime volume. 1>&2
echo [local] Place an initialized volume there or set CODEFENDER_PRODUCTION_SIGNATURE_DIR. 1>&2
popd
exit /b 1

:help
echo Usage: start_local.cmd
echo Runs engine.app:app on localhost ^(default port 18001^) with CPU-only inference.
echo Requires an initialized SHA256/fuzzy blacklist and allowlist volume ^(default: signatures^).
echo Overrides: CODEFENDER_PORT, CODEFENDER_PYEXE, CODEFENDER_MODEL_PATH,
echo            CODEFENDER_PRODUCTION_SIGNATURE_DIR, CODEFENDER_DISASM_BACKEND.
exit /b 0
