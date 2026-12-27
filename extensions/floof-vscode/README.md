# Floof for Visual Studio Code

Language support for [Floof](https://boxdev2008.github.io/Floof/) (`.floof` files):

- Syntax highlighting and a file icon
- Diagnostics as you type
- Completion and hover
- Go to definition, find references and rename

## Setup

Highlighting works right away. Everything else comes from the language server built into the Floof compiler:

1. [Install Floof](https://boxdev2008.github.io/Floof/install.html).
2. Add `floof` to your `PATH`, or set `floof.server.path` to the executable.
3. Open a folder with `.floof` files. The server treats each workspace folder as one program.

If you install or update the compiler while VS Code is open, run **Floof: Restart Language Server** from the command palette. After changing `PATH`, restart VS Code.

## Settings

| Setting | Default | Description |
| --- | --- | --- |
| `floof.server.path` | `floof` | Path to the compiler. A bare name is looked up on `PATH` |
| `floof.server.enabled` | `true` | Start the language server |
| `floof.defines` | `[]` | `@feat` flags to treat as defined, like `-D` |
| `floof.trace.server` | `off` | Log messages between VS Code and the server |

## Building from source

```
npm install
npm run package
```

This creates a `.vsix` file, which you can install with `code --install-extension <file>`.
