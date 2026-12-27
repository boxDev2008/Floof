<p align="center">
  <img src="content/logo.svg" alt="Floof logo" width="160">
</p>

<h1 align="center">Floof</h1>

<p align="center">
  Yet another language that tries to be the modern C equivalent.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/C%2B%2B20-00599C?style=for-the-badge&logo=cplusplus&logoColor=white" alt="C++20">
  <img src="https://img.shields.io/badge/LLVM-262D3A?style=for-the-badge&logo=llvm&logoColor=white" alt="LLVM">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache%202.0-blue?style=for-the-badge" alt="License: Apache 2.0"></a>
  <img src="https://img.shields.io/badge/platform-Linux%20%7C%20Windows-lightgrey?style=for-the-badge" alt="Platforms: Linux | Windows">
  <img src="https://img.shields.io/badge/arch-x86__64%20%7C%20arm64-lightgrey?style=for-the-badge" alt="Architecture: x86_64, arm64">
  <img src="https://img.shields.io/badge/language-Floof-B48CFF?style=for-the-badge" alt="Language: Floof">
</p>

---

Floof is a small compiled language that feels like C, with some modern additions: modules, generics, overloading, `match` and easy printing. It compiles to native code through LLVM and calls C libraries directly.

```rust
using core.containers;

struct Point
{
    f32 x;
    f32 y;
}

pub i32 main()
{
    List<Point> points;
    list_push(&points, Point{ x: 1.0, y: 2.0 });
    list_push(&points, Point{ x: 3.5, y: -1.0 });

    for usize i = 0; i < points.size; i++
    {
        println("point {}: ({}, {})", i, points.data[i].x, points.data[i].y);
    }

    list_free(&points);
    return 0;
}
```

## Features

- **C-like syntax**: `Type name = value;`, pointers and structs work the way you expect
- **Modules**: every file is a module named by its path, `game.shop.open()` to use one, `using` to shorten it, `pub` to share from it, no headers
- **Generics and overloading** for functions and structs
- **`match`** on enums
- **Variadic printing**: `println("{} + {} = {}", a, b, a + b)` works with any type
- **C interop**: declare an `extern` and call it, with no glue code needed
- **Platform flags**: `@feat(LINUX)`, `@feat(WIN32)` and your own build flags
- **Batteries included**: ready-made bindings for raylib, GLFW, Vulkan, SQLite, Lua, Box2D, miniaudio, Dear ImGui and stb
- **Editor support**: a built-in language server (`floof lsp`), a VS Code extension and a Vim plugin

## Performance

The same small program in Floof and in C: recursive `fib(38)`, a sieve of primes up to 200 million, and a 700×700 matrix multiply.

<p align="center">
  <img src="content/benchmark.svg" alt="Compile time and run time of Floof, gcc and clang at each optimization level">
</p>

With `-O minimal`, Floof runs as fast as `clang -O2` (both use LLVM's optimizer) and compiles faster than gcc and clang at every level. gcc's lead in run time comes almost entirely from `fib`, where it turns part of the recursion into a loop.

| | |
| --- | --- |
| CPU | AMD Ryzen 7 7800X3D (8 cores, 16 threads) |
| Memory | 64 GB |
| OS | Arch Linux, kernel 7.3.6 |
| Compilers | Floof (LLVM 23.1.5), clang 23.1.5, gcc 16.2.1 |
| Method | compile time is the median of 7 builds including linking, run time the best of 5 runs |

This is one small CPU-bound program, so treat it as a rough picture, not a verdict.

## Platform support

| Platform | Architecture | Status    |
| -------- | ------------ | --------- |
| Linux    | x86_64, arm64 | Supported |
| Windows  | x86_64, arm64 | Supported (arm64 untested) |
| macOS    | —            | Untested  |

## Installing

Download the archive for your platform from [GitHub Releases](https://github.com/boxDev2008/Floof/releases), unzip it and put the `floof` folder on your `PATH`. It has everything needed to build programs for Linux and Windows. See [Getting Started](https://boxdev2008.github.io/Floof/install.html) for the commands.

## Building from source

You need **Python** 3.9 or newer, **clang** and the **LLVM** and **LLD** libraries. Compiled Floof programs are linked by an LLD built into the compiler, so using Floof needs no clang. The C runtimes for Linux and Windows come with the release in `lib/build`; when building from source, `tools/thirdparty/build.py` sets them up (Linux only).

**Linux**

```sh
python3 build.py Release  # or Debug
```

**Windows** (set `LLVM_DIR` to your LLVM install first)

```bat
python build.py Release
```

The compiler is written to `bin/<Config>-<OS>-<arch>/`. It looks for its standard library in the closest `lib/` folder, next to it or in a folder above it, or in `$FLOOF_HOME/lib`.

## Quick start

```sh
floof main.floof                 # compile one file into ./main
floof mygame -o bin/mygame       # compile every .floof file under mygame/
floof mygame -O minimal          # optimized build (none, minimal or aggressive)
floof mygame -g -D VERBOSE       # debug build with an extra @feat flag
floof mygame -L libs -l foo      # link a C library
floof lsp                        # start the language server
```

Run `floof --help` for all options.

## Learn

The [**documentation**](https://boxdev2008.github.io/Floof/docs.html) on the website teaches the whole language through complete programs, from "Hello Floof!" to a small raylib game.

## Editor support

Install [Floof Language](https://marketplace.visualstudio.com/items?itemName=boxDev2008.floof-vscode) from the VS Code Marketplace, or run `code --install-extension boxDev2008.floof-vscode`. The source is in [`extensions/floof-vscode`](extensions/floof-vscode). It adds:

- syntax highlighting
- a file icon for `.floof` files
- language server features: diagnostics, completion, hover, go to definition, references and rename

[`extensions/floof-vim`](extensions/floof-vim) adds filetype detection and syntax highlighting for Vim and Neovim. `floof lsp` works with any LSP client; see [Compiler & Tooling](https://boxdev2008.github.io/Floof/compiler.html#vim-and-neovim) for setup.

## Project layout

```
src/         the compiler (C++)
lib/core/    standard library: containers, strings, math, numeric limits, hashing, filesystem, threading
lib/libc/    C standard library bindings
lib/vendor/  third-party library bindings
tools/       binding generator and third-party build scripts
extensions/  VS Code extension and Vim plugin
```

## License

Floof is licensed under the [Apache License 2.0](LICENSE).
