const fs = require("fs");
const path = require("path");
const vscode = require("vscode");
const { LanguageClient, TransportKind } = require("vscode-languageclient/node");

let client = null;

function findOnPath(name) {
    const exts = process.platform === "win32" ? (process.env.PATHEXT || ".EXE").split(";") : [""];
    for (const dir of (process.env.PATH || "").split(path.delimiter)) {
        for (const ext of exts) {
            const candidate = path.join(dir, name + ext);
            try {
                if (fs.statSync(candidate).isFile()) return candidate;
            } catch (_) {}
        }
    }
    return null;
}

function resolveServerPath() {
    const configured = vscode.workspace.getConfiguration("floof").get("server.path") || "floof";
    if (path.isAbsolute(configured)) return fs.existsSync(configured) ? configured : null;
    if (!configured.includes("/") && !configured.includes("\\")) return findOnPath(configured);

    const folder = vscode.workspace.workspaceFolders && vscode.workspace.workspaceFolders[0];
    const resolved = folder ? path.join(folder.uri.fsPath, configured) : path.resolve(configured);
    return fs.existsSync(resolved) ? resolved : null;
}

async function start(context) {
    const config = vscode.workspace.getConfiguration("floof");
    if (!config.get("server.enabled")) return;

    const command = resolveServerPath();
    if (!command) {
        // Not awaited, so activation does not hang until the message is dismissed
        vscode.window.showErrorMessage(
            `Floof: could not find the compiler ('${config.get("server.path")}'). ` +
            "Install it and add it to your PATH, or set 'floof.server.path' to the floof executable.",
            "Install Floof", "Open Settings").then((choice) => {
                if (choice === "Install Floof")
                    vscode.env.openExternal(vscode.Uri.parse("https://boxdev2008.github.io/Floof/install.html"));
                else if (choice === "Open Settings")
                    vscode.commands.executeCommand("workbench.action.openSettings", "floof.server.path");
            });
        return;
    }

    const serverOptions = {
        run: { command, args: ["lsp"], transport: TransportKind.stdio },
        debug: { command, args: ["lsp"], transport: TransportKind.stdio },
    };

    const clientOptions = {
        documentSelector: [{ scheme: "file", language: "flooflang" }],
        synchronize: {
            fileEvents: [
                vscode.workspace.createFileSystemWatcher("**/*.floof"),
            ],
        },
        initializationOptions: {
            defines: config.get("defines") || [],
        },
    };

    client = new LanguageClient("floof", "Floof Language Server", serverOptions, clientOptions);
    await client.start();
}

async function stop() {
    if (!client) return;
    const c = client;
    client = null;
    await c.stop();
}

async function activate(context) {
    context.subscriptions.push(
        vscode.commands.registerCommand("floof.restartServer", async () => {
            await stop();
            await start(context);
        }),
        vscode.workspace.onDidChangeConfiguration(async (e) => {
            if (e.affectsConfiguration("floof.server") || e.affectsConfiguration("floof.defines")) {
                await stop();
                await start(context);
            }
        })
    );
    await start(context);
}

function deactivate() {
    return stop();
}

module.exports = { activate, deactivate };
