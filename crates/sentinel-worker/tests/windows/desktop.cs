using System;
using System.Drawing;
using System.Runtime.InteropServices;
using System.Threading;
using System.Windows.Forms;

public static class Desktop
{
    [DllImport("user32.dll")] static extern bool SetCursorPos(int x, int y);
    [DllImport("user32.dll", SetLastError = true)] static extern uint SendInput(uint n, Input[] inputs, int size);
    [DllImport("user32.dll")] static extern uint MapVirtualKey(uint code, uint kind);
    [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] public static extern int GetKeyboardType(int kind);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern bool EnumDisplaySettingsW(string device, int mode, byte[] into);

    [StructLayout(LayoutKind.Sequential)] struct Rect { public int Left, Top, Right, Bottom; }
    delegate bool Each(IntPtr window, IntPtr parameter);
    [DllImport("user32.dll")] static extern bool EnumWindows(Each each, IntPtr parameter);
    [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr window);
    [DllImport("user32.dll")] static extern bool GetWindowRect(IntPtr window, out Rect rect);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetClassNameW(IntPtr window, System.Text.StringBuilder into, int size);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetWindowTextW(IntPtr window, System.Text.StringBuilder into, int size);
    [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr window, out uint process);
    [DllImport("user32.dll")] static extern IntPtr WindowFromPoint(Point at);

    /// Whose window it is, and where.
    public static string Named(IntPtr window)
    {
        var name = new System.Text.StringBuilder(200);
        var title = new System.Text.StringBuilder(200);
        GetClassNameW(window, name, 200);
        GetWindowTextW(window, title, 200);
        uint process;
        GetWindowThreadProcessId(window, out process);
        Rect r;
        GetWindowRect(window, out r);
        string program;
        try { program = System.Diagnostics.Process.GetProcessById((int)process).ProcessName; } catch (ArgumentException) { program = "?"; }
        return window + " " + program + " " + name + " '" + title + "' " + r.Left + "," + r.Top + " to " + r.Right + "," + r.Bottom;
    }

    public static string At(int x, int y) { return Named(WindowFromPoint(new Point(x, y))); }

    /// The windows on the screen, the front ones first.
    public static string[] Visible()
    {
        var all = new System.Collections.Generic.List<string>();
        EnumWindows((window, parameter) => { if (IsWindowVisible(window)) all.Add(Named(window)); return true; }, IntPtr.Zero);
        return all.ToArray();
    }

    /// The sizes the display can have.
    public static string Modes()
    {
        var modes = new System.Collections.Generic.SortedSet<string>();
        var mode = new byte[220];
        mode[68] = 220;
        for (int n = 0; EnumDisplaySettingsW(null, n, mode); n++)
            modes.Add(BitConverter.ToInt32(mode, 172) + "x" + BitConverter.ToInt32(mode, 176));
        return string.Join(" ", modes);
    }
    [DllImport("kernel32.dll")] public static extern uint WTSGetActiveConsoleSessionId();
    [DllImport("d3d11.dll")]
    static extern int D3D11CreateDeviceAndSwapChain(IntPtr adapter, int type, IntPtr software, uint flags, IntPtr levels,
        uint count, uint sdk, ref Swap swap, out IntPtr chain, out IntPtr device, out int level, out IntPtr context);

    // The layout of INPUT on 64 bits: the union begins at 8 and is as large as its mouse part.
    [StructLayout(LayoutKind.Explicit, Size = 40)]
    struct Input
    {
        [FieldOffset(0)] public uint Type;
        [FieldOffset(20)] public uint MouseFlags;
        [FieldOffset(8)] public ushort Key;
        [FieldOffset(10)] public ushort Scan;
        [FieldOffset(12)] public uint KeyFlags;
    }

    static void Send(Input input)
    {
        if (SendInput(1, new[] { input }, 40) != 1)
            throw new Exception("SendInput: error " + Marshal.GetLastWin32Error());
    }

    public static void Click(int x, int y)
    {
        SetCursorPos(x, y);
        Thread.Sleep(50);
        Send(new Input { Type = 0, MouseFlags = 2 });
        Thread.Sleep(30);
        Send(new Input { Type = 0, MouseFlags = 4 });
        Thread.Sleep(300);
    }

    /// Types lower-case letters: as "key", "scan" code or "unicode" character.
    public static string Typed(string text, string how)
    {
        Window.Invoke((Action)(() => { Box.Text = ""; Box.Focus(); }));
        foreach (char c in text)
        {
            ushort key = (ushort)char.ToUpper(c);
            var down = new Input { Type = 1 };
            if (how == "key") down.Key = key;
            else if (how == "scan") { down.Scan = (ushort)MapVirtualKey(key, 0); down.KeyFlags = 8; }
            else { down.Scan = c; down.KeyFlags = 4; }
            Send(down);
            down.KeyFlags |= 2;
            Send(down);
            Thread.Sleep(20);
        }
        Thread.Sleep(300);
        return (string)Window.Invoke((Func<string>)(() => Box.Text));
    }

    public static Form Window;
    static TextBox Box;
    public static int Clicks;

    public static IntPtr BoxHandle() { return (IntPtr)Window.Invoke((Func<IntPtr>)(() => Box.Handle)); }

    public static string Focused()
    {
        return (string)Window.Invoke((Func<string>)(() => Window.ActiveControl.Name + " focused " + Window.ActiveControl.Focused));
    }

    public static void Show()
    {
        var shown = new ManualResetEvent(false);
        var thread = new Thread(() =>
        {
            Window = new Form { Text = "sentinel-window", Width = 500, Height = 300, StartPosition = FormStartPosition.CenterScreen, TopMost = true, BackColor = Color.Lime };
            Box = new TextBox { Name = "box", Left = 20, Top = 20, Width = 300 };
            var button = new Button { Name = "press", Text = "press", Left = 20, Top = 80, Width = 120, Height = 40 };
            button.Click += (s, e) => Clicks++;
            Window.Controls.Add(Box);
            Window.Controls.Add(button);
            Window.Shown += (s, e) => shown.Set();
            Application.Run(Window);
        });
        thread.SetApartmentState(ApartmentState.STA);
        thread.IsBackground = true;
        thread.Start();
        if (!shown.WaitOne(20000)) throw new Exception("the window did not open");
        Thread.Sleep(700);
    }

    public static string Pixel(int x, int y)
    {
        using (var bitmap = new Bitmap(1, 1))
        using (var graphics = Graphics.FromImage(bitmap))
        {
            graphics.CopyFromScreen(x, y, 0, 0, bitmap.Size);
            var c = bitmap.GetPixel(0, 0);
            return c.R + "," + c.G + "," + c.B;
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    struct Swap { public int W, H, RateN, RateD, Format, Lines, Scaling, Samples, Quality, Usage, Count; public IntPtr Window; public int Windowed, Effect, Flags; }
    delegate int Present(IntPtr self, uint interval, uint flags);
    delegate int GetBuffer(IntPtr self, uint index, ref Guid id, out IntPtr buffer);
    delegate int CreateView(IntPtr self, IntPtr resource, IntPtr description, out IntPtr view);
    delegate void Clear(IntPtr self, IntPtr view, float[] color);

    static D Method<D>(IntPtr o, int slot)
    {
        var at = Marshal.ReadIntPtr(Marshal.ReadIntPtr(o), slot * IntPtr.Size);
        return (D)(object)Marshal.GetDelegateForFunctionPointer(at, typeof(D));
    }

    /// The color on the screen after WARP, the software renderer, painted a window magenta.
    public static string Rendered()
    {
        using (var form = new Form { Width = 300, Height = 300, Left = 0, Top = 0, StartPosition = FormStartPosition.Manual, TopMost = true })
        {
            form.Show();
            Application.DoEvents();
            var swap = new Swap { W = 256, H = 256, Format = 28, Samples = 1, Usage = 0x20, Count = 2, Window = form.Handle, Windowed = 1, Effect = 4 };
            IntPtr chain, device, context, buffer, view;
            int level;
            Marshal.ThrowExceptionForHR(D3D11CreateDeviceAndSwapChain(IntPtr.Zero, 5, IntPtr.Zero, 0x20, IntPtr.Zero, 0, 7, ref swap, out chain, out device, out level, out context));
            var id = new Guid("6f15aaf2-d208-4e89-9ab4-489535d34f9c");
            Marshal.ThrowExceptionForHR(Method<GetBuffer>(chain, 9)(chain, 0, ref id, out buffer));
            Marshal.ThrowExceptionForHR(Method<CreateView>(device, 9)(device, buffer, IntPtr.Zero, out view));
            Method<Clear>(context, 50)(context, view, new[] { 1f, 0f, 1f, 1f });
            Marshal.ThrowExceptionForHR(Method<Present>(chain, 8)(chain, 1, 0));
            for (int i = 0; i < 10; i++) { Application.DoEvents(); Thread.Sleep(50); }
            var at = form.PointToScreen(new Point(60, 60));
            return Pixel(at.X, at.Y);
        }
    }
}
