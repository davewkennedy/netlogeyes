# NetLogEyes

See who visits your website, straight from your web server's own log
files. No tracking scripts, no cookies, no third-party analytics: the logs
never leave your computer.

![Overview](docs/screenshots/01-overview-dark.png)

*Screenshots use invented traffic and reserved test addresses.*

## What it does

- Reads IIS logs (W3C format, `u_ex*.log`). Apache support is planned.
- Imports only new lines on each run, so a year of logs re-checks in
  under a second.
- Tells people from bots. Every visitor gets a label (Person, Unsure,
  Likely bot, Known bot) and a plain-English reason, for example
  "Asked for /wp-login.php, which scanners probe for".
- Visits per day, top pages, where visits come from, browsers, operating
  systems and devices.
- Right-click any row to *show only* that or *hide* it; every panel
  follows. Filters stack as chips.
- Filters can last for this session, be **Always On**, or be saved
  **On Demand**. Saved filters live in one plain JSON file.
- Exclude your own addresses so your visits never count.
- Dark theme by default, light theme available. Local time or UTC.
- Runs on Windows and Linux (.NET 10 + Avalonia).

Coming next: raw log view with Excel-style column filters, bot and
audience screens, PDF and CSV export, filter import/export, Apache logs.
See [REQUIREMENTS.txt](REQUIREMENTS.txt) and the
[concept mockups](docs/concept-mockups/png/).

## Build and run

Needs the [.NET 10 SDK](https://dotnet.microsoft.com/download).

```
dotnet run --project src/NetLogEyes.App
```

Then open **Log sources** and add the folder your server writes its logs
to (on IIS usually `C:\inetpub\logs\LogFiles\W3SVC1`).

There is also a command-line tool:

```
dotnet run --project src/NetLogEyes.Cli -- import <log-folder> --site example.com
dotnet run --project src/NetLogEyes.Cli -- stats --people --days 30
dotnet run --project src/NetLogEyes.Cli -- generate <folder> --days 30
```

`generate` writes realistic invented logs for trying the app out.

### A build for a machine without .NET

```
tools/publish.sh                 # win-x64 and linux-x64
tools/publish.sh linux-x64       # or name the platforms
```

This makes self-contained folders in `dist/` (about 110 MB each; never
committed): `NetLogEyes-<platform>/` for the app and
`netlogeyes-cli-<platform>/` for the command-line tool. Copy one anywhere
and run `NetLogEyes` or `netlogeyes` in it. The script runs in bash on
Linux or WSL and in Git Bash on Windows, and uploads nothing. A Linux
folder built on Windows loses the execute bit on the way: run
`chmod +x NetLogEyes` (or `netlogeyes`) after copying it over.

## Where things are kept

| What | Windows | Linux |
|------|---------|-------|
| Database | `%LOCALAPPDATA%\NetLogEyes\netlogeyes.db` | `~/.local/share/NetLogEyes/` |
| Settings and filters | `%APPDATA%\NetLogEyes\` | `~/.config/NetLogEyes/` |

Set `NETLOGEYES_DATA` or `NETLOGEYES_CONFIG` to use other folders.

## Privacy

Your logs contain your visitors' IP addresses. NetLogEyes only reads them
and keeps its database on your machine. This repository holds no real
traffic: tests and screenshots use generated logs with addresses from
the ranges reserved for documentation (RFC 5737), and
`tools/privacy-check.sh` runs before every commit to keep it that way.

## Tests

```
dotnet test
```

## Licence

MIT. See [LICENSE](LICENSE).

Third-party pieces:

- [Avalonia](https://avaloniaui.net/) (MIT): the user interface.
- [PDFsharp and MigraDoc](https://www.pdfsharp.com/) 6.2.4 (MIT): PDF export.
  Kept at 6.2.4 on purpose: later releases are AGPL.
- [Inter](https://rsms.me/inter/) 3.19 font (SIL Open Font License 1.1),
  embedded in PDF exports. Licence text:
  [src/NetLogEyes.Core/Export/Fonts/LICENSE-Inter.txt](src/NetLogEyes.Core/Export/Fonts/LICENSE-Inter.txt).
