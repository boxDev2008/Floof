@echo off
setlocal

set CONFIG=%1
if "%CONFIG%"=="" set CONFIG=Debug

if /I "%CONFIG%"=="Debug" (
    set "CXXFLAGS=/std:c++20 /Od /Zi /MDd /DDEBUG"
    set "OUTDIR=bin\Debug-Windows-x64"
) else if /I "%CONFIG%"=="Release" (
    set "CXXFLAGS=/std:c++20 /O2 /MD /DNDEBUG /flto"
    set "OUTDIR=bin\Release-Windows-x64"
) else (
    echo Usage: build.bat [Debug^|Release]
    exit /b 1
)

if "%LLVM_DIR%"=="" (
    echo LLVM_DIR is not set.
    echo Set LLVM_DIR to your LLVM installation directory.
    exit /b 1
)

if not exist "%OUTDIR%" mkdir "%OUTDIR%"

rem Link every LLVM component library (lld needs many beyond the code generator's) except the C API DLL import lib
set "LLVM_LIBS="
for %%f in ("%LLVM_DIR%\lib\LLVM*.lib") do (
    if /I not "%%~nxf"=="LLVM-C.lib" call set "LLVM_LIBS=%%LLVM_LIBS%% %%~nxf"
)

clang-cl ^
    %CXXFLAGS% ^
    /I"src" ^
    /I"%LLVM_DIR%\include" ^
    /Fe:"%OUTDIR%\floof.exe" ^
    src\build.cpp ^
    tools\dist\libxml2_stub.c ^
    /link ^
    /LIBPATH:"%LLVM_DIR%\lib" ^
    lldELF.lib ^
    lldMinGW.lib ^
    lldCOFF.lib ^
    lldCommon.lib ^
    %LLVM_LIBS% ^
    version.lib ^
    ntdll.lib

if errorlevel 1 exit /b %errorlevel%

if not exist "lib\build\windows-x64\runtime\crt2.o" (
    echo Note: lib\build\windows-x64 is missing. Copy it from a floof release or run tools/thirdparty/build.sh on Linux.
)

echo Built %OUTDIR%\floof.exe