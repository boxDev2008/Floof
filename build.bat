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
    lldCOFF.lib ^
    lldCommon.lib ^
    %LLVM_LIBS% ^
    version.lib ^
    ntdll.lib

if errorlevel 1 exit /b %errorlevel%

rem compiler-rt's builtins, which floof links into every program
if not exist "lib\build\runtime" mkdir "lib\build\runtime"
set "RT_LIB="
for /d %%d in ("%LLVM_DIR%\lib\clang\*") do (
    if exist "%%d\lib\windows\clang_rt.builtins-x86_64.lib" set "RT_LIB=%%d\lib\windows\clang_rt.builtins-x86_64.lib"
)
if "%RT_LIB%"=="" (
    echo Could not find clang_rt.builtins-x86_64.lib under %LLVM_DIR%\lib\clang
    exit /b 1
)
copy /y "%RT_LIB%" "lib\build\runtime\clang_rt.builtins.lib" > nul

echo Built %OUTDIR%\floof.exe