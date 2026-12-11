using System.Text.Json;
using IsaTool.Core.Settings;
using Terminal.Gui.Drawing;
using Terminal.Gui.ViewBase;
using Terminal.Gui.Views;
using Attribute = Terminal.Gui.Drawing.Attribute;

namespace IsaTool.App.Shell;

/// <summary>Available application color themes.</summary>
public enum AppTheme
{
    Default,
    Matrix,
    RedTeam,
}

/// <summary>Applies and persists the application's selected color theme.</summary>
public sealed class AppearanceController
{
    private const string SettingsName = "appearance";
    private readonly Window _window;
    private readonly View? _windowBorder;
    private readonly View? _hostBorder;
    private readonly SettingsStore _settings;
    private readonly string _windowTitle;
    private readonly Scheme? _windowBorderScheme;
    private readonly Scheme? _hostBorderScheme;

    public AppearanceController(Window window, FrameView host, string settingsDirectory)
    {
        _window = window;
        _windowBorder = window.Border.View;
        _hostBorder = host.Border.View;
        _windowTitle = window.Title;
        _windowBorderScheme = _windowBorder is { HasScheme: true } ? _windowBorder.GetScheme() : null;
        _hostBorderScheme = _hostBorder is { HasScheme: true } ? _hostBorder.GetScheme() : null;
        _settings = new SettingsStore(settingsDirectory);
        var path = Path.Combine(settingsDirectory, SettingsName + ".json");
        try
        {
            var saved = JsonSerializer.Deserialize<AppearanceSettings>(File.ReadAllText(path));
            if (saved is null || !Enum.TryParse<AppTheme>(saved.Theme, out var theme)
                || !Enum.IsDefined(theme) || theme.ToString() != saved.Theme)
            {
                throw new JsonException("Unknown or missing theme.");
            }

            Current = theme;
        }
        catch (FileNotFoundException) { }
        catch (DirectoryNotFoundException) { }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            Warning = $"Could not load theme settings: {ex.Message}";
            _window.Title = _windowTitle + " [theme settings error: see Themes]";
        }

        Apply();
    }

    /// <summary>Gets the currently selected theme.</summary>
    public AppTheme Current { get; private set; }

    /// <summary>Gets any startup settings error.</summary>
    public string? Warning { get; private set; }

    /// <summary>Persists and applies a theme.</summary>
    public void Select(AppTheme theme)
    {
        if (!Enum.IsDefined(theme))
        {
            throw new ArgumentOutOfRangeException(nameof(theme));
        }

        _settings.Save(SettingsName, new AppearanceSettings { Theme = theme.ToString() });
        Current = theme;
        Warning = null;
        _window.Title = _windowTitle;
        Apply();
    }

    private void Apply()
    {
        var (scheme, border) = Current switch
        {
            AppTheme.Default => ((Scheme?)null, (Scheme?)null),
            AppTheme.Matrix => CreateTheme(new Color(120, 255, 140), new Color(0, 0, 0),
                new Color(60, 220, 100), new Color(90, 180, 90), new Color(20, 35, 20)),
            AppTheme.RedTeam => CreateTheme(new Color(238, 232, 230), new Color(24, 22, 25),
                new Color(255, 100, 100), new Color(255, 100, 100), new Color(45, 40, 43)),
            _ => throw new InvalidOperationException("Unknown theme."),
        };
        _window.SetScheme(scheme);
        _windowBorder?.SetScheme(border ?? _windowBorderScheme);
        _hostBorder?.SetScheme(border ?? _hostBorderScheme);
        Redraw(_window);
    }

    private static (Scheme, Scheme) CreateTheme(Color foreground, Color background, Color accent, Color border, Color editable)
    {
        var normal = new Attribute(foreground, background);
        var selected = new Attribute(new Color(0, 0, 0), accent);
        var scheme = new Scheme
        {
            Normal = normal,
            HotNormal = new Attribute(accent, background),
            Focus = selected,
            HotFocus = selected,
            Active = selected,
            HotActive = selected,
            Highlight = selected,
            Editable = new Attribute(foreground, editable),
            ReadOnly = normal,
            Disabled = new Attribute(new Color(170, 170, 170), background),
        };
        return (scheme, new Scheme(new Attribute(border, background)));
    }

    private static void Redraw(View view)
    {
        view.SetNeedsDraw();
        foreach (var child in view.SubViews)
        {
            Redraw(child);
        }
    }

    private sealed class AppearanceSettings
    {
        public string? Theme { get; set; }
    }
}
