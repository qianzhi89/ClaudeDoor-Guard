using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Threading;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Markup;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Media.Imaging;
using System.Windows.Shapes;

namespace ClaudeDoor
{
    public static class Program
    {
        [STAThread]
        public static void Main()
        {
            bool first;
            using (var show = new EventWaitHandle(false, EventResetMode.AutoReset, @"Local\ClaudeDoor.Show", out first))
            {
                if (!first)
                {
                    show.Set();
                    return;
                }
                var app = new Application();
                Window window = new Launcher().Window;
                var wait = ThreadPool.RegisterWaitForSingleObject(show, delegate(object state, bool timedOut)
                {
                    if (window.Dispatcher.HasShutdownStarted) return;
                    window.Dispatcher.BeginInvoke(new Action(delegate()
                    {
                        if (window.WindowState == WindowState.Minimized)
                            window.WindowState = WindowState.Normal;
                        window.Show();
                        window.Activate();
                    }));
                }, null, Timeout.Infinite, false);
                app.Run(window);
                wait.Unregister(null);
            }
        }
    }

    public sealed class Launcher
    {
        private readonly Button refreshButton;
        private readonly Button syncLangButton;
        private readonly Button startButton;
        private readonly Button fixButton;
        private readonly TextBlock fixButtonText;
        private readonly TextBlock statusText;
        private readonly Border summaryBadge;
        private readonly TextBlock summaryBadgeText;
        private readonly Border exitCard;
        private readonly Ellipse exitDot;
        private readonly TextBlock exitIpText;
        private readonly TextBlock exitSubText;
        private readonly StackPanel checkListPanel;
        private readonly DoorVisual door = new DoorVisual();

        private bool busy;
        private bool isOpen;
        private ScanReport lastReport;
        private Process claude;

        private static readonly Brush WhiteBrush = FreezeBrush(0xF8, 0xF5, 0xF2);
        private static readonly Brush MutedBrush = FreezeBrush(0xC7, 0xBD, 0xB5);
        private static readonly Brush OrangeBrush = FreezeBrush(0xD9, 0x77, 0x57);
        private static readonly Brush PassBrush = FreezeBrush(0x5E, 0xC2, 0x8B);
        private static readonly Brush WarnBrush = FreezeBrush(0xE6, 0xB4, 0x50);
        private static readonly Brush FailBrush = FreezeBrush(0xE0, 0x6C, 0x62);
        private static readonly Brush RowBg = FreezeBrushArgb(0xB0, 0x11, 0x11, 0x13);
        private static readonly Brush RowWarnBg = FreezeBrushArgb(0xBA, 0x22, 0x1C, 0x12);
        private static readonly Brush RowFailBg = FreezeBrushArgb(0xC4, 0x24, 0x14, 0x14);
        private static readonly Brush RowBorder = FreezeBrushArgb(0x20, 0xFF, 0xFF, 0xFF);
        private static readonly Brush RowWarnBorder = FreezeBrushArgb(0x58, 0xE6, 0xB4, 0x50);
        private static readonly Brush RowFailBorder = FreezeBrushArgb(0x68, 0xE0, 0x6C, 0x62);
        private static readonly Brush BadgePassBg = FreezeBrushArgb(0x2E, 0x5E, 0xC2, 0x8B);
        private static readonly Brush BadgeWarnBg = FreezeBrushArgb(0x2E, 0xE6, 0xB4, 0x50);
        private static readonly Brush BadgeFailBg = FreezeBrushArgb(0x32, 0xE0, 0x6C, 0x62);
        private static readonly Brush BadgeBusyBg = FreezeBrushArgb(0x24, 0xFF, 0xFF, 0xFF);
        private static readonly Brush EdgeBrush = FreezeBrushArgb(0x4B, 0xFF, 0xFF, 0xFF);

        public Window Window { get; private set; }

        public Launcher()
        {
            Assembly assembly = typeof(Launcher).Assembly;
            using (Stream markup = assembly.GetManifestResourceStream("ClaudeDoor.xaml"))
                Window = (Window)XamlReader.Load(markup);
            using (Stream icon = assembly.GetManifestResourceStream("ClaudeDoor.ico"))
                Window.Icon = BitmapFrame.Create(icon, BitmapCreateOptions.PreservePixelFormat, BitmapCacheOption.OnLoad);

            refreshButton = (Button)Window.FindName("RefreshButton");
            syncLangButton = (Button)Window.FindName("SyncLangButton");
            startButton = (Button)Window.FindName("StartButton");
            fixButton = (Button)Window.FindName("FixButton");
            fixButtonText = (TextBlock)Window.FindName("FixButtonText");
            statusText = (TextBlock)Window.FindName("StatusText");
            summaryBadge = (Border)Window.FindName("SummaryBadge");
            summaryBadgeText = (TextBlock)Window.FindName("SummaryBadgeText");
            exitCard = (Border)Window.FindName("ExitCard");
            exitDot = (Ellipse)Window.FindName("ExitDot");
            exitIpText = (TextBlock)Window.FindName("ExitIpText");
            exitSubText = (TextBlock)Window.FindName("ExitSubText");
            checkListPanel = (StackPanel)Window.FindName("CheckListPanel");

            ((Border)Window.FindName("DoorHost")).Child = door;
            ((Border)Window.FindName("GlassGrain")).Background = CreateGrain();

            ((Grid)Window.FindName("Header")).MouseLeftButtonDown += DragHeader;
            ((Button)Window.FindName("CloseButton")).Click += delegate(object s, RoutedEventArgs e) { Window.Close(); };
            refreshButton.Click += delegate(object s, RoutedEventArgs e) { RunScanAsync(); };
            syncLangButton.Click += RunSyncLanguageAsync;
            fixButton.Click += RunFixAsync;
            startButton.Click += StartClaude;
            Window.Loaded += delegate(object s, RoutedEventArgs e) { RunScanAsync(); };
            Window.PreviewKeyDown += CloseOnEscape;
            Window.Closed += delegate(object s, EventArgs e) { ReleaseClaude(); };
        }

        private void DragHeader(object sender, MouseButtonEventArgs args)
        {
            if (args.LeftButton == MouseButtonState.Pressed)
                Window.DragMove();
        }

        private void CloseOnEscape(object sender, KeyEventArgs args)
        {
            if (args.Key != Key.Escape) return;
            args.Handled = true;
            Window.Close();
        }

        private async void RunScanAsync()
        {
            if (busy) return;
            busy = true;
            refreshButton.IsEnabled = false;
            syncLangButton.Visibility = Visibility.Collapsed;
            startButton.Visibility = Visibility.Collapsed;
            fixButton.Visibility = Visibility.Collapsed;
            startButton.IsDefault = false;
            fixButton.IsDefault = false;
            SetDoorOpen(false);

            summaryBadge.Background = BadgeBusyBg;
            summaryBadgeText.Foreground = MutedBrush;
            summaryBadgeText.Text = "检测中…";
            exitDot.Fill = OrangeBrush;
            exitCard.BorderBrush = EdgeBrush;
            exitIpText.Text = "正在并发执行 17 项网络与设备检测…";
            exitSubText.Text = "";
            statusText.Text = "正在自动识别代理内核、IP 纯净度、DNS/DoH、TLS、QUIC、防火墙与语言匹配…";

            RenderCheckItems(SecurityScanner.CreatePendingSkeleton());

            try
            {
                ScanReport report = await SecurityScanner.RunFullScanAsync();
                lastReport = report;
                ApplyReport(report);
            }
            catch (Exception ex)
            {
                summaryBadge.Background = BadgeFailBg;
                summaryBadgeText.Foreground = FailBrush;
                summaryBadgeText.Text = "检测异常";
                exitDot.Fill = FailBrush;
                exitCard.BorderBrush = RowFailBorder;
                exitIpText.Text = "检测过程中发生异常";
                statusText.Text = "检测异常：" + ex.Message;
            }
            finally
            {
                busy = false;
                refreshButton.IsEnabled = true;
            }
        }

        private void ApplyReport(ScanReport report)
        {
            RenderCheckItems(report.Items);

            string kernelTag = (report.ProxyInfo != null && report.ProxyInfo.Detected)
                ? report.ProxyInfo.KernelName
                : (report.CanEnter ? "透明代理" : "无内核");

            string cityOrColo = (report.GeoInfo != null && !string.IsNullOrEmpty(report.GeoInfo.CityName))
                ? report.GeoInfo.CityName
                : (report.ExitColo ?? "");

            if (!string.IsNullOrEmpty(report.ExitIp))
            {
                string locPart = string.IsNullOrEmpty(report.ExitCountry) ? "" : (" · " + report.ExitCountry);
                string cityPart = string.IsNullOrEmpty(cityOrColo) ? "" : (" (" + cityOrColo + ")");
                exitIpText.Text = report.ExitIp + locPart + cityPart;
                exitSubText.Text = kernelTag + (report.TargetRegion != null ? (" · " + report.TargetRegion.ClaudePakLocale) : "");
            }
            else
            {
                exitIpText.Text = "未检测到海外出口";
                exitSubText.Text = kernelTag;
            }

            // Optional non-blocking language sync button whenever language advisory is Warn
            if (report.HasLanguageWarn && report.TargetRegion != null)
            {
                syncLangButton.Content = "同步 " + report.TargetRegion.ClaudePakLocale;
                syncLangButton.Visibility = Visibility.Visible;
                syncLangButton.IsEnabled = true;
            }
            else
            {
                syncLangButton.Visibility = Visibility.Collapsed;
            }

            if (report.CanEnter)
            {
                exitDot.Fill = PassBrush;
                exitCard.BorderBrush = PassBrush;
                if (report.WarnCount > 0)
                {
                    summaryBadge.Background = BadgeWarnBg;
                    summaryBadgeText.Foreground = WarnBrush;
                    summaryBadgeText.Text = string.Format("通过 {0}/{1} · {2} 提醒", report.PassCount, report.Items.Count, report.WarnCount);
                    statusText.Text = string.Format("安全通过 ({0:HH:mm:ss}) · {1} 项柔和提醒不阻拦进入（悬停条目查看详情）", report.CheckedAt, report.WarnCount);
                }
                else
                {
                    summaryBadge.Background = BadgePassBg;
                    summaryBadgeText.Foreground = PassBrush;
                    summaryBadgeText.Text = string.Format("{0}/{1} 全绿通过", report.PassCount, report.Items.Count);
                    statusText.Text = string.Format("检测完成 ({0:HH:mm:ss}) · 全部网络与设备安全项已通过", report.CheckedAt);
                }

                fixButton.Visibility = Visibility.Collapsed;
                fixButton.IsDefault = false;
                startButton.IsDefault = true;
                ShowButtonAnimated(startButton);
            }
            else
            {
                exitDot.Fill = FailBrush;
                exitCard.BorderBrush = RowFailBorder;
                summaryBadge.Background = BadgeFailBg;
                summaryBadgeText.Foreground = FailBrush;
                summaryBadgeText.Text = string.Format("通过 {0}/{1} · 异常 {2}", report.PassCount, report.Items.Count, report.FailCount);

                foreach (CheckItemResult item in report.Items)
                {
                    if (item.Status == CheckStatus.Fail)
                    {
                        statusText.Text = item.Title + "：" + item.Summary;
                        break;
                    }
                }

                int autoCount = report.AutoFixableFailCount;
                if (autoCount == 0)
                {
                    fixButtonText.Text = string.Format("有 {0} 项需手动处理 · 点击重新检测", report.FailCount);
                }
                else if (autoCount < report.FailCount)
                {
                    fixButtonText.Text = report.AnyFailNeedsAdmin
                        ? string.Format("一键修复 {0}/{1} 项可修复异常（需管理员授权）", autoCount, report.FailCount)
                        : string.Format("一键修复 {0}/{1} 项可修复异常并重检", autoCount, report.FailCount);
                }
                else
                {
                    fixButtonText.Text = report.AnyFailNeedsAdmin
                        ? string.Format("一键修复 {0} 项异常并重检（需管理员授权）", report.FailCount)
                        : string.Format("一键修复 {0} 项异常并重检", report.FailCount);
                }

                startButton.Visibility = Visibility.Collapsed;
                startButton.IsDefault = false;
                fixButton.IsDefault = true;
                ShowButtonAnimated(fixButton);
            }
        }

        private async void RunFixAsync(object sender, RoutedEventArgs args)
        {
            if (busy || lastReport == null) return;
            if (lastReport.AutoFixableFailCount == 0)
            {
                RunScanAsync();
                return;
            }

            busy = true;
            refreshButton.IsEnabled = false;
            syncLangButton.IsEnabled = false;
            fixButton.IsEnabled = false;
            statusText.Text = lastReport.AnyFailNeedsAdmin
                ? "正在执行加固修复（请在弹出的 Windows UAC 窗口点击「是」）…"
                : "正在执行本地修复…";

            FixOutcome outcome = null;
            try
            {
                outcome = await SecurityHardener.FixFailedAsync(lastReport);
            }
            catch (Exception ex)
            {
                outcome = new FixOutcome { Executed = false, Message = "修复异常：" + ex.Message };
            }
            finally
            {
                fixButton.IsEnabled = true;
                busy = false;
            }

            if (outcome.UserCancelledUac)
            {
                refreshButton.IsEnabled = true;
                syncLangButton.IsEnabled = true;
                statusText.Text = outcome.Message;
                return;
            }

            statusText.Text = outcome.Message;
            RunScanAsync();
        }

        private async void RunSyncLanguageAsync(object sender, RoutedEventArgs args)
        {
            if (busy || lastReport == null) return;
            busy = true;
            refreshButton.IsEnabled = false;
            syncLangButton.IsEnabled = false;
            startButton.IsEnabled = false;
            fixButton.IsEnabled = false;
            statusText.Text = "正在按出口国家同步 Claude 与浏览器语言…";

            FixOutcome outcome = null;
            try
            {
                outcome = await SecurityHardener.SyncLanguagesAsync(lastReport);
            }
            catch (Exception ex)
            {
                outcome = new FixOutcome { Executed = false, Message = "语言同步异常：" + ex.Message };
            }
            finally
            {
                startButton.IsEnabled = true;
                fixButton.IsEnabled = true;
                busy = false;
            }

            statusText.Text = outcome.Message;
            RunScanAsync();
        }

        private async void StartClaude(object sender, RoutedEventArgs args)
        {
            if (busy || lastReport == null || !lastReport.CanEnter) return;
            busy = true;
            startButton.IsEnabled = false;
            refreshButton.IsEnabled = false;
            syncLangButton.IsEnabled = false;
            statusText.Text = "正在启动 Claude 桌面端…";

            try
            {
                using (Process existing = DesktopApp.FindMainProcess())
                {
                    if (existing != null)
                    {
                        SetDoorOpen(true);
                        statusText.Text = "Claude 桌面端已在运行，正在唤起窗口…";
                        using (DesktopApp.StartDirectProtected(lastReport.ClaudeInfo)) { }
                        await System.Threading.Tasks.Task.Delay(650);
                        Window.Close();
                        return;
                    }
                }

                claude = DesktopApp.StartDirectProtected(lastReport.ClaudeInfo);
                SetDoorOpen(true);
                statusText.Text = "已安全进入 Claude 桌面端";
                await System.Threading.Tasks.Task.Delay(750);
                Window.Close();
            }
            catch (Exception ex)
            {
                SetDoorOpen(false);
                statusText.Text = "启动失败：" + ex.Message;
                startButton.IsEnabled = true;
                refreshButton.IsEnabled = true;
                syncLangButton.IsEnabled = true;
                busy = false;
            }
        }

        private void RenderCheckItems(List<CheckItemResult> items)
        {
            checkListPanel.Children.Clear();
            AppendCategoryGroup("网络防泄露与线路检测（10）", CheckCategory.Network, items);
            AppendCategoryGroup("设备与本地 Claude 检测（7）", CheckCategory.Device, items);
        }

        private void AppendCategoryGroup(string header, CheckCategory category, List<CheckItemResult> items)
        {
            var headerBlock = new TextBlock
            {
                Text = header,
                FontSize = 10.5,
                FontWeight = FontWeights.SemiBold,
                Foreground = MutedBrush,
                Margin = new Thickness(4, category == CheckCategory.Network ? 1 : 7, 4, 4)
            };
            checkListPanel.Children.Add(headerBlock);

            foreach (CheckItemResult item in items)
            {
                if (item.Category != category) continue;
                checkListPanel.Children.Add(BuildCheckRow(item));
            }
        }

        private UIElement BuildCheckRow(CheckItemResult item)
        {
            bool isFail = item.Status == CheckStatus.Fail;
            bool isWarn = item.Status == CheckStatus.Warn;
            bool isPass = item.Status == CheckStatus.Pass;

            var rowBorder = new Border
            {
                CornerRadius = new CornerRadius(7),
                Background = isFail ? RowFailBg : (isWarn ? RowWarnBg : RowBg),
                BorderBrush = isFail ? RowFailBorder : (isWarn ? RowWarnBorder : RowBorder),
                BorderThickness = new Thickness(1),
                Padding = new Thickness(9, 5, 9, 5),
                Margin = new Thickness(0, 0, 0, 4),
                ToolTip = item.Title + "\r\n" + item.Detail
            };
            ToolTipService.SetShowDuration(rowBorder, 20000);

            var grid = new Grid();
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(14) });
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            var dot = new Ellipse
            {
                Width = 6.5,
                Height = 6.5,
                VerticalAlignment = VerticalAlignment.Center,
                HorizontalAlignment = HorizontalAlignment.Left,
                Fill = isPass ? PassBrush : (isFail ? FailBrush : (isWarn ? WarnBrush : OrangeBrush))
            };
            Grid.SetColumn(dot, 0);
            grid.Children.Add(dot);

            var title = new TextBlock
            {
                Text = item.Title,
                FontSize = 11.5,
                Foreground = WhiteBrush,
                VerticalAlignment = VerticalAlignment.Center,
                TextTrimming = TextTrimming.CharacterEllipsis
            };
            Grid.SetColumn(title, 1);
            grid.Children.Add(title);

            var summary = new TextBlock
            {
                Text = item.Summary,
                FontSize = 10.5,
                Foreground = isFail ? FailBrush : (isWarn ? WarnBrush : (isPass ? MutedBrush : OrangeBrush)),
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(8, 0, 0, 0),
                MaxWidth = 188,
                TextTrimming = TextTrimming.CharacterEllipsis
            };
            Grid.SetColumn(summary, 2);
            grid.Children.Add(summary);

            rowBorder.Child = grid;
            return rowBorder;
        }

        private void ShowButtonAnimated(Button btn)
        {
            btn.IsEnabled = true;
            if (btn.Visibility != Visibility.Visible)
            {
                btn.Visibility = Visibility.Visible;
                btn.BeginAnimation(UIElement.OpacityProperty,
                    new DoubleAnimation(0, 1, TimeSpan.FromMilliseconds(180)));
            }
        }

        private void ReleaseClaude()
        {
            if (claude != null)
            {
                claude.Dispose();
                claude = null;
            }
        }

        private void SetDoorOpen(bool open)
        {
            if (isOpen == open) return;
            isOpen = open;
            door.BeginAnimation(DoorVisual.OpenAmountProperty,
                new DoubleAnimation(isOpen ? 1 : 0, TimeSpan.FromMilliseconds(isOpen ? 490 : 350))
                {
                    EasingFunction = new CubicEase { EasingMode = EasingMode.EaseInOut }
                });
        }

        private static Brush FreezeBrush(byte r, byte g, byte b)
        {
            var brush = new SolidColorBrush(Color.FromRgb(r, g, b));
            brush.Freeze();
            return brush;
        }

        private static Brush FreezeBrushArgb(byte a, byte r, byte g, byte b)
        {
            var brush = new SolidColorBrush(Color.FromArgb(a, r, g, b));
            brush.Freeze();
            return brush;
        }

        private static Brush CreateGrain()
        {
            const int size = 64;
            var random = new Random(9);
            var pixels = new byte[size * size * 4];
            for (int index = 0; index < pixels.Length; index += 4)
            {
                byte shade = random.Next(2) == 0 ? (byte)0 : (byte)255;
                pixels[index] = shade;
                pixels[index + 1] = shade;
                pixels[index + 2] = shade;
                pixels[index + 3] = (byte)random.Next(0, 11);
            }

            var grain = BitmapSource.Create(size, size, 96, 96, PixelFormats.Bgra32, null, pixels, size * 4);
            var brush = new ImageBrush(grain)
            {
                TileMode = TileMode.Tile,
                ViewportUnits = BrushMappingMode.Absolute,
                Viewport = new Rect(0, 0, size, size),
                Stretch = Stretch.None
            };
            brush.Freeze();
            return brush;
        }
    }

    internal sealed class DoorVisual : FrameworkElement
    {
        public static readonly DependencyProperty OpenAmountProperty =
            DependencyProperty.Register("OpenAmount", typeof(double), typeof(DoorVisual),
                new FrameworkPropertyMetadata(0.0, FrameworkPropertyMetadataOptions.AffectsRender));

        private static readonly Brush Coral = MakeBrush(0xD9, 0x77, 0x57);
        private static readonly Brush CoralLight = MakeBrush(0xF0, 0x9C, 0x7B);
        private static readonly Brush CoralShade = MakeBrush(0xA9, 0x50, 0x35);
        private static readonly Brush Coal = MakeBrush(0x16, 0x12, 0x11);
        private static readonly Brush Handle = MakeBrush(0x52, 0x2A, 0x1F);
        private static readonly Brush InnerGlow = MakeBrush(0x36, 0x24, 0x1D);
        private static readonly Pen FramePen = MakePen(Coral, 3);
        private static readonly Pen LeafPen = MakePen(CoralLight, 1.1);
        private static readonly Pen DetailPen = MakePen(CoralShade, 1);

        protected override void OnRender(DrawingContext drawing)
        {
            double open = (double)GetValue(OpenAmountProperty);
            drawing.DrawRoundedRectangle(Coal, FramePen, new Rect(23, 12, 50, 73), 4, 4);
            drawing.DrawRoundedRectangle(InnerGlow, null, new Rect(45, 18, 22, 61), 2, 2);
            drawing.DrawLine(FramePen, new Point(16, 85), new Point(80, 85));

            var hingeTop = new Point(29.5, 18.5);
            var hingeBottom = new Point(29.5, 79.5);
            var edgeTop = new Point(66.5 - 17 * open, 18.5 - 11 * open);
            var edgeBottom = new Point(edgeTop.X, 79.5 + 12 * open);
            var leaf = new StreamGeometry();
            using (StreamGeometryContext outline = leaf.Open())
            {
                outline.BeginFigure(hingeTop, true, true);
                outline.LineTo(edgeTop, true, false);
                outline.LineTo(edgeBottom, true, false);
                outline.LineTo(hingeBottom, true, false);
            }

            drawing.DrawGeometry(Coral, LeafPen, leaf);
            drawing.DrawLine(DetailPen, new Point(35, 25 - 2 * open), new Point(35, 73 + 2 * open));
            drawing.DrawEllipse(Handle, null, new Point(edgeTop.X - 7.5 + 2.5 * open, 51), 2.15 - 0.55 * open, 2.15);
        }

        private static Brush MakeBrush(byte red, byte green, byte blue)
        {
            var brush = new SolidColorBrush(Color.FromRgb(red, green, blue));
            brush.Freeze();
            return brush;
        }

        private static Pen MakePen(Brush brush, double thickness)
        {
            var pen = new Pen(brush, thickness) { StartLineCap = PenLineCap.Round, EndLineCap = PenLineCap.Round };
            pen.Freeze();
            return pen;
        }
    }
}
