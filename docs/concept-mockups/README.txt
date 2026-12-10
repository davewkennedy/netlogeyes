NetLogEyes concept mockups (2026-12-09)
=======================================

Six screens drawn while the requirements were being worked out with the
product owner. They show intended layout, wording and behaviour. Where a
mockup and REQUIREMENTS.txt disagree, the requirements win.

Files (Claude Design canvas format; they need the canvas runtime to
render, so read them as source here):

  canvas.json        board layout and titles
  Main.dc.html       1 Overview: filter bar, chips, cross-filtering,
                     Export PDF dialog
  Audience.dc.html   2 Audience: browser, OS, device, versions, geo later
  Bots.dc.html       3 Bots: labels, reasons, overrides
  Settings.dc.html   4 Sources & settings: log folders, theme, defaults
  Filters.dc.html    5 Filters: Always On / On Demand / session, import
                     review with conflicts
  RawLog.dc.html     6 Raw log: expandable lines, right-click filters,
                     IP masking

png/ holds screenshots of every screen (dark theme), plus states with
dialogs open: filtered Overview, PDF export, light theme, filter import
(summary and decide-for-each), expanded raw log line, raw log right-click.

All data is invented. IP addresses are from the reserved documentation
ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24).

Known gaps versus REQUIREMENTS.txt: the raw log shows a fixed subset of
columns (no column chooser or autofilter yet), there is no time zone
selector, and each board's theme toggle only affects that board.
