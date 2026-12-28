// Loads Python (Pyodide) in a background thread so the screen does not freeze. No cryptography here.
const BASE = "https://cdn.jsdelivr.net/pyodide/v0.26.4/full/";
importScripts(BASE + "pyodide.js");

const ready = (async () => {
    const py = await loadPyodide({ indexURL: BASE });
    for (const name of ["crypto_core.py", "bridge.py"]) {
        py.FS.writeFile(name, await (await fetch("/" + name)).text());
    }
    py.runPython("import sys; sys.path.insert(0, '.')");
    return py.pyimport("bridge");
})();

onmessage = async ({ data }) => {
    try {
        const bridge = await ready;
        postMessage({ id: data.id, result: JSON.parse(bridge.handle(JSON.stringify(data.args))) });
    } catch (err) {
        postMessage({ id: data.id, error: String(err.message || err) });
    }
};
