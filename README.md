# NetLogEyes

<img src="docs/brand/icon.png" alt="NetLogEyes logo" width="108" align="right"/>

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
- Count **All** visitors, **People only** or **Bots only**, on every
  screen. Only visitors labelled Person are people; Unsure ones go with
  the bots, so the two always add up to All.
- Visits per day, top pages, where visits come from, browsers, operating
  systems and devices.
- Click any row to *show only* that (Ctrl+click adds to it); right-click
  for more: *hide* it, clear it, or, on the Bots screen, *see its lines*
  in the raw log. Every panel follows, and filters stack as chips. Click
  empty space to clear the filters; **Undo** (or Ctrl+Z) brings them
  back.
- Filters can last for this session, be **Always On**, or be saved
  **On Demand**, and apply everywhere or to the raw log only.
- **Filter profiles**: named sets of saved filters (one plain JSON file
  each), switched in one step from the filter bar, plus an **All
  profiles** set that always applies. Each site remembers its profile.
  Import a filter file as a new profile, export one, rename, duplicate
  or delete them on the Filters screen. If an entry in a file can't be
  read, the rest still load, the app says which entry and why, and it
  leaves that file alone until you fix it.
- **Import automatically**, per folder: while the app is open, new and
  growing log files are read as the web server writes them (complete
  lines only), and the screens catch up without losing your place,
  filters or open line. Log sources shows each folder's last import
  and any problem.
- **Remove site** on Log sources takes a site out with everything
  imported for it, after saying what goes. The log files are never
  touched, so it can be added again from them.
- Exclude your own addresses so your visits never count; pick yours from
  the most recent visitors, with no network lookup.
- **Audience**: visits by hour and weekday, new against returning
  visitors, landing pages, browser versions, errors.
- **Pages & referrers**: top, landing and exit pages, referring sites
  and pages, search terms, and one page close up.
- **Errors**: errors per day, status codes, broken links on your own
  pages, server errors, and missing pages people asked for.
- **Bots**: who is crawling, why each visitor got its label, and a list
  of every visitor you can override. Your label applies to every site,
  now and later; tick Whole IP to cover an address whatever its user
  agent. Your labels are one CSV file (`visitor-flags.csv`) that you can
  edit, export and import. If an imported file disagrees with you, you
  are asked first.
- **Attacks**: the known vulnerabilities (CVEs) someone probed for, one
  row each with its title, severity, requests, addresses, how many the
  server answered with a 2xx (flagged, as those are the ones to look at
  first), and first and last seen. Sort by any column; a click opens the
  raw log with just that CVE's requests, and Back comes back. Below it,
  the other attacks (SQL injection, path traversal...) that match no
  known CVE, by kind. A request that matches several CVEs counts toward
  each.
- **Trap paths** (on Log sources, per site): paths that exist nowhere and
  are linked nowhere, such as ones you Disallow in robots.txt. Anyone who
  asks for one is labelled Likely bot, and saving relabels past visitors
  straight away. Lines from robots.txt can be pasted as they are.
- **IP Addresses**: a list of addresses, prefixes or ranges you want to
  keep an eye on, with a name, group and notes (one plain JSON file).
  Sort by last seen, requests or label; entries active since you last
  opened them are marked new. Open one for everything it did in the date
  range (your filters are ignored unless you tick Apply my filters), its
  raw lines, and for a range the addresses in it. Click a page, status
  or referring site in its overview to narrow its raw lines to that
  (a chip in the entry; your session filters stay as they are). Tick
  two to compare them side by side. Right-click any address in the app
  to add it.
  After an import, a banner names the entries that are back since you
  last opened them; a click lists them first. Untick "Alert me when
  it's back" for an entry to keep it quiet.
- **Raw log**: every line, Excel-style column filters, a from/to time
  range, sorting, and the full original line on a click. Fields the app
  doesn't know (`cs(Cookie)`, say) show as extra columns. Lines come a
  page of 1,000 at a time; **Load more** adds the next 1,000, 10,000,
  100,000 or 500,000 below them (up to 1,000,000 at once), with a
  filling bar and Stop while it works.
- **Threats and CVEs** in the raw log: lines that carry an attack in the
  address are tinted and named (SQL injection, path traversal...), and
  lines that look like the published probe for a known vulnerability
  show its CVE, with the severity and title on a click. It shows what
  was tried, not that it worked. About 1,800 CVEs come with the app,
  from the
  [Nuclei templates](https://github.com/projectdiscovery/nuclei-templates)
  (MIT); **Get the latest signatures** in Settings fetches newer ones.
  That button is the only thing in the app that uses the network, and
  it sends no log data.
- **Queries** in the raw log: type a condition such as
  `status >= 400 and page like '/blog/%' and not agent contains 'bot'`.
  Mistakes are underlined and explained as you type; column names and
  example values are suggested (Tab takes one); Enter applies it as a
  "Where ..." filter chip that can be saved like any other. Up and Down
  recall the last 20; "?" lists every column with examples. Save...
  keeps a query under a name; Saved lists them to pick (it fills the
  box), rename or delete, and imports or exports them as a file to share.
  Queries are checked and parameterised, never run as typed.
- **Country** of each address: a Country column in the raw log (sort,
  filter, `country = 'DE'` in a query), the visitors list, the flags and
  IP Addresses, with the name on a hover; LAN for a private address.
  It comes from DB-IP's free
  [IP to Country Lite](https://db-ip.com/db/download/ip-to-country-lite)
  file (CC BY 4.0). **Not included here: you download it** (the CSV
  file, about 5 MB; a new one each month) and put it in a `geo` folder
  next to the app, or pick it with **Choose file...** in Settings. The
  newest month is used. NetLogEyes never downloads it, and no address
  leaves your machine. Each address gets its country once, kept with it
  in the database; addresses already there get theirs in the background.
  A country is where the address's network is registered, not where the
  person is (a VPN or a cloud server shows its own). IP Geolocation by
  [DB-IP](https://db-ip.com). In the raw log, the country's flag stands
  before its code.
- PDF reports (printed light, with or without tables) and CSV export of
  the raw log.
- **Mask IP addresses** for screenshots and screen sharing: the last
  part of every address on screen becomes `x` (198.51.100.x;
  2001:db8:0:x for IPv6), also inside agents, referrers and queries.
  PDF and CSV exports have their own Mask box. Masking changes only what
  is shown or exported: filters, the database and your log files keep
  the full address, and text you type yourself is not masked.
- Settings: dark, light or match the system theme; local time, UTC or
  any time zone; where new filters apply; the scope each run starts
  with. Settings are saved as you change them.
- **About**, below Settings: the version, when this copy was built, and
  the licence, with the third-party parts and theirs.
- **Tables fit your data**: drag a heading's edge to resize a column,
  double-click it to fit the text, right-click the headings to reset.
  The app remembers the widths.
- **Back and forward** with the mouse's side buttons: the last screen,
  with the filters, dates and site it had.
- Keyboard: Esc closes a dialog, Ctrl+F opens a column search in the raw
  log (or the time zone search in Settings), Ctrl+Z undoes Clear
  filters.
- Runs on Windows and Linux (.NET 10 + Avalonia).

Coming next: Apache logs. See [REQUIREMENTS.txt](REQUIREMENTS.txt) and
the [concept mockups](docs/concept-mockups/png/).

| | |
|---|---|
| ![Bots](docs/screenshots/07-bots-dark.png) | ![Raw log](docs/screenshots/68-raw-log-cve.png) |
| ![Audience, light theme](docs/screenshots/12-audience-light.png) | ![Settings](docs/screenshots/32-settings.png) |
| ![IP Addresses](docs/screenshots/48-ip-addresses.png) | ![Two IP Addresses entries compared](docs/screenshots/53-ip-compare.png) |

More in [docs/screenshots](docs/screenshots/).

## Query language

The box above the raw log takes a condition, like SQL's WHERE. It is
checked as you type and turned into parameters; it is never run as
typed.

| Kind | Write |
|---|---|
| Compare | `=` `!=` `<` `<=` `>` `>=` |
| Text | `like '%x%'` (`%` is any run of characters), `contains 'x'` |
| List | `in (a, b)` |
| Combine | `and`, `or`, `not`, `( )` |

Quote text that has spaces: `label = 'known bot'`. An address can be a
prefix (`ip = 198.51.100.`) or a range (`ip = 198.51.100.0/24`). Times
are in the app's time zone: `time >= '2026-12-01 08:00'`.

Columns: `time`, `ip`, `method`, `page`, `query`, `status`,
`substatus`, `win32`, `ms` (time taken), `referrer`, `agent`,
`browser`, `version`, `os`, `device`, `label`, `server ip`, `port`,
`user`, `host`, `bytes sent`, `bytes received`, `type`, `threat`, `cve`,
`severity`, `site`, `country`. Most also answer to
their IIS name (`cs-uri-stem`, `sc-status`, ...); "?" next to the box
lists them all with examples.

Examples:

    status >= 400 and page like '/blog/%'
    not agent contains 'bot' and method in (GET, HEAD)
    (status = 404 or status = 410) and referrer contains 'example.com'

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
dotnet run --project src/NetLogEyes.Cli -- countries dbip-country-lite-2026-12.csv.gz
```

`generate` writes realistic invented logs for trying the app out.

### Versions

Versions are the build's date plus a count: `YYYY.MM.DD.N`, for example
`2026.12.14.1` for the first published build of that day and
`2026.12.14.2` for the second. `tools/publish.sh` keeps the count (in
`dist/build-count.txt`, never committed); any other build, including
development builds, tests and CI, is `.0`. About shows the version, the
commit it was built from, and the build date and time.

### A build for a machine without .NET

```
tools/publish.sh                 # win-x64 and linux-x64
tools/publish.sh linux-x64       # or name the platforms
```

This makes self-contained folders in `dist/` (never committed):
`NetLogEyes-<platform>/` for the app (about 110 MB) and
`netlogeyes-cli-<platform>/` for the command-line tool (about 85 MB).
Copy one anywhere
and run `NetLogEyes` or `netlogeyes` in it. The script runs in bash on
Linux or WSL and in Git Bash on Windows, and uploads nothing. A Linux
folder built on Windows loses the execute bit on the way: run
`chmod +x NetLogEyes` (or `netlogeyes`) after copying it over.

## Where things are kept

| What | Windows | Linux |
|------|---------|-------|
| Database | `%LOCALAPPDATA%\NetLogEyes\netlogeyes.db` | `~/.local/share/NetLogEyes/` |
| Settings and filters | `%APPDATA%\NetLogEyes\` | `~/.config/NetLogEyes/` |
| Country file (DB-IP) | `geo` in the database's folder, or next to the app | the same |

Set `NETLOGEYES_DATA` or `NETLOGEYES_CONFIG` to use other folders. The
**Settings** screen shows both, with a button to open each. A small
`app.log` next to the database records start and shutdown times and
export errors (no log lines). Only one copy of the app runs per database.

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

The screenshots and the click-through checks come from
`tools/NetLogEyes.Shots`, which drives the app headless. It is for
generated data only: it changes the database it is given and writes
log files into that database's folders, so it refuses to run unless
every log there carries the generator's header. Make a scratch set
first:

```
dotnet run --project src/NetLogEyes.Cli -- generate <scratch>/logs --days 30 --seed 1
dotnet run --project src/NetLogEyes.Cli -- import <scratch>/logs --site demo.example --db <scratch>/demo.db
dotnet run --project tools/NetLogEyes.Shots -- <scratch>/demo.db <scratch>/shots
```

## Licence

MIT. See [LICENSE](LICENSE).

Third-party pieces:

- [Avalonia](https://avaloniaui.net/) (MIT): the user interface.
- [CommunityToolkit.Mvvm](https://github.com/CommunityToolkit/dotnet)
  (MIT): view models.
- [Microsoft.Data.Sqlite](https://github.com/dotnet/efcore) (MIT) and
  [SQLite](https://sqlite.org/) (public domain): the database.
- [PDFsharp and MigraDoc](https://www.pdfsharp.com/) 6.2.4 (MIT): PDF export.
  Kept at 6.2.4 on purpose: later releases are AGPL.
- [Inter](https://rsms.me/inter/) 3.19 font (SIL Open Font License 1.1),
  embedded in PDF exports. Licence text:
  [src/NetLogEyes.Core/Export/Fonts/LICENSE-Inter.txt](src/NetLogEyes.Core/Export/Fonts/LICENSE-Inter.txt).
- [Nuclei templates](https://github.com/projectdiscovery/nuclei-templates)
  (MIT): the CVE signatures; [YamlDotNet](https://github.com/aaubry/YamlDotNet)
  (MIT): reading them.
- [DB-IP IP to Country Lite](https://db-ip.com/db/download/ip-to-country-lite)
  (CC BY 4.0): the Country column. Not included here: you download it.
  IP Geolocation by [DB-IP](https://db-ip.com).
- [flag-icons](https://github.com/lipis/flag-icons) 7.9.0 (MIT): the
  country flags in the raw log, drawn as small PNGs. Licence text:
  [src/NetLogEyes.App/Assets/flags/LICENSE-flag-icons.txt](src/NetLogEyes.App/Assets/flags/LICENSE-flag-icons.txt).

[NOTICES.txt](NOTICES.txt) has them all, with what NetLogEyes does with
the DB-IP file (reads it into a lookup table; never changes it) and the
flags (draws each once at 32 x 24).
