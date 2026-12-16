using System.Drawing;
using System.Drawing.Drawing2D;
using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace VPNWarden.App;

internal sealed partial class Tray : IDisposable
{
    private readonly NotifyIcon _icon;
    private readonly ToolStripMenuItem _title = new() { Enabled = false };
    private readonly ToolStripMenuItem _pause = new("Pause");
    private readonly ToolStripMenuItem _resume = new("Resume");
    private string _color = "";

    public Tray(Action open, Action<int> pause, Action resume, Action exit)
    {
        foreach (var (label, minutes) in new[] { ("5 minutes", 5), ("15 minutes", 15), ("1 hour", 60) })
            _pause.DropDownItems.Add(label, null, (_, _) => pause(minutes));
        _resume.Click += (_, _) => resume();

        var menu = new ContextMenuStrip();
        menu.Items.AddRange([_title, new ToolStripSeparator(), new ToolStripMenuItem("Open VPNWarden", null, (_, _) => open()),
            _pause, _resume, new ToolStripSeparator(), new ToolStripMenuItem("Close tray app (protection continues)", null, (_, _) => exit())]);

        _icon = new NotifyIcon { ContextMenuStrip = menu };
        _icon.MouseClick += (_, e) => { if (e.Button == MouseButtons.Left) open(); };
        _icon.BalloonTipClicked += (_, _) => open();
        Update(StatusView.From(new()), paused: false);
        _icon.Visible = true;
    }

    public void Update(StatusView view, bool paused)
    {
        _title.Text = view.Headline;
        _pause.Visible = !paused;
        _resume.Visible = paused;
        _icon.Text = $"VPNWarden: {view.Headline}";
        if (view.Color == _color) return;
        _color = view.Color;
        var old = _icon.Icon;
        _icon.Icon = Draw(ColorTranslator.FromHtml(view.Color));
        if (old is not null)
        {
            DestroyIcon(old.Handle);
            old.Dispose();
        }
    }

    public void Notify(string title, string text, bool warning) =>
        _icon.ShowBalloonTip(5000, title, text, warning ? ToolTipIcon.Warning : ToolTipIcon.Info);

    private static Icon Draw(Color color)
    {
        using var bitmap = new Bitmap(32, 32);
        using (var g = Graphics.FromImage(bitmap))
        using (var brush = new SolidBrush(color))
        using (var pen = new Pen(Color.White, 3.2f) { StartCap = LineCap.Round, EndCap = LineCap.Round, LineJoin = LineJoin.Round })
        using (var shield = new GraphicsPath())
        {
            g.SmoothingMode = SmoothingMode.AntiAlias;
            shield.AddLines([new PointF(16, 1), new PointF(29, 6), new PointF(29, 15)]);
            shield.AddBezier(29, 15, 29, 23, 23, 28.5f, 16, 31);
            shield.AddBezier(16, 31, 9, 28.5f, 3, 23, 3, 15);
            shield.AddLine(3, 15, 3, 6);
            shield.CloseFigure();
            g.FillPath(brush, shield);
            g.DrawLines(pen, [new PointF(10, 16), new PointF(14.5f, 20.5f), new PointF(22.5f, 11.5f)]);
        }
        return Icon.FromHandle(bitmap.GetHicon());
    }

    public void Dispose()
    {
        _icon.Visible = false;
        _icon.Dispose();
    }

    [LibraryImport("user32")]
    private static partial int DestroyIcon(nint handle);
}
