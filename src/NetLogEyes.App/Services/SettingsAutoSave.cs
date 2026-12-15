using Avalonia.Threading;
using NetLogEyes.Service;

namespace NetLogEyes.App.Services;

/// <summary>
/// Writes the settings file about a second after any change (only when
/// something changed), so a change is kept even if the app is killed, not
/// only at shutdown (Peggy's bug 4). A plain timer posts the check to the
/// UI thread, where the settings are changed, so it never reads them
/// half-changed.
/// </summary>
public sealed class SettingsAutoSave : IDisposable
{
    private readonly Timer _timer;
    private bool _failed;

    private SettingsAutoSave(AppSettings settings, string path)
    {
        _timer = new Timer(_ => Dispatcher.UIThread.Post(() =>
        {
            bool ok = settings.SaveIfChanged(path);
            if (!ok && !_failed) AppLog.Write("settings not saved");   // once, not every second
            _failed = !ok;
        }), null, TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(1));
    }

    public static SettingsAutoSave Start(AppSettings settings, string path) => new(settings, path);

    public void Dispose() => _timer.Dispose();
}
