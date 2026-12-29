# Contributing to StartupScope

Thanks for helping improve StartupScope. By participating, you agree to follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Report bugs and suggest features

Use [GitHub Issues](https://github.com/loquetis/StartupScope/issues):

- **Bugs:** open a bug report and include the StartupScope version, Windows version, steps to reproduce, expected vs actual behavior, and any logs or screenshots.
- **Features:** open a feature request describing the problem and the change you want.

Please do **not** open a public issue for security problems. Follow [SECURITY.md](SECURITY.md) instead.

## Development workflow

1. Fork [loquetis/StartupScope](https://github.com/loquetis/StartupScope) and clone your fork.
2. Create a branch from `main` for your change.
3. Make the change and run the tests below.
4. Push the branch to your fork and open a pull request against `main`. Fill in the pull request template.

## Run from source

StartupScope is a Windows desktop app: a localhost Python server plus a web UI. Runtime code uses the Python standard library only.

```text
python launcher.py
```

Optional flags: `--port <1024-65535>` and `--no-window`. The default port is `8772` (override with `STARTUPSCOPE_PORT`). Data is stored in `%APPDATA%\StartupScope` (override with `STARTUPSCOPE_DATA`).

On non-Windows systems the UI can still start, but the startup-item list is empty.

## Tests

From the repository root:

```text
python tests/test_engine.py
python tests/test_server.py
python tests/test_should_exit.py
python tests/test_single_instance.py
python tests/uitest.py
```

`tests/uitest.py` needs Playwright (`pip install playwright`) and headless Chrome. It uses a fake Windows platform from `tests/fakeplat.py`.

On Windows only:

```text
python tests\test_windows.py
```

That script talks to the real registry, tasks, and signatures, and only touches items named `StartupScopeTest-*`. No admin rights are required.

## Build

On Windows, with PyInstaller installed (`pip install pyinstaller`):

```text
pyinstaller --noconfirm --clean StartupScope.spec
```

`build.ps1` also builds `dist\StartupScope.exe` with PyInstaller. The packaged app is not code-signed.

## Coding style

Match the existing code:

- Keep the Python standard library as the only runtime dependency.
- Identify startup items by opaque id; do not send registry paths, task names, or file paths from the browser.
- Run external commands as argument lists, without a shell.
- Build UI with text-only DOM helpers (`Kit.el`); do not use `innerHTML`.
