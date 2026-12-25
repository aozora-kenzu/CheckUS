using System.Collections.Specialized;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Input.Platform;
using Avalonia.Interactivity;
using Avalonia.Platform.Storage;
using Avalonia.VisualTree;
using CheckUS.App.ViewModels;
using CheckUS.Core.Models;
using CheckUS.Core.Services.Storage;

namespace CheckUS.App.Views;

public sealed partial class MainWindow : Window
{
    private readonly MainWindowViewModel _vm;
    private readonly PortableStorageService _storage;
    private PixelPoint _lastNormalPosition;
    private Size _lastNormalSize = new(1360, 840);

    private bool _isDraggingLogsSplitter;
    private Point _logsDragStartPoint;
    private double _logsDragStartHeight;

    private bool _isDraggingInspectorSplitter;
    private Point _inspectorDragStartPoint;
    private double _inspectorDragStartWidth;

    public MainWindow()
    {
        InitializeComponent();
        _vm = null!;
        _storage = null!;
    }

    public MainWindow(MainWindowViewModel viewModel, PortableStorageService storage)
    {
        InitializeComponent();
        _vm = viewModel;
        _storage = storage;
        DataContext = _vm;

        ApplySmoothAnimationClass(_vm.ForceSmoothAnimations && !_vm.ReducedMotion);
        _vm.SmoothAnimationsChanged += ApplySmoothAnimationClass;
        _vm.FilteredLogs.CollectionChanged += FilteredLogs_OnCollectionChanged;

        RestoreWindowState();
        SyncWindowChromeState();

        PositionChanged += (_, _) => CaptureNormalBounds();
        PropertyChanged += (_, e) =>
        {
            if (e.Property == BoundsProperty)
            {
                CaptureNormalBounds();
            }
            else if (e.Property == WindowStateProperty)
            {
                CaptureNormalBounds();
                SyncWindowChromeState();
            }
        };

        KeyDown += MainWindow_OnKeyDown;
        Closing += MainWindow_OnClosing;
    }

    private void ApplySmoothAnimationClass(bool enabled)
    {
        Classes.Set("smooth-anim", enabled);
    }

    /// <summary>
    /// Memfokuskan dan mengembalikan jendela dari minimized ketika instance kedua dibuka.
    /// </summary>
    public void BringToFrontFromSecondInstance()
    {
        if (WindowState == WindowState.Minimized)
        {
            WindowState = WindowState.Normal;
        }

        Show();
        Activate();
        Topmost = true;
        Topmost = false;
    }

    private void RestoreWindowState()
    {
        var state = _storage.LoadWindowState();
        Width = Math.Clamp(state.Width, MinWidth, 3840);
        Height = Math.Clamp(state.Height, MinHeight, 2160);
        _lastNormalSize = new Size(Width, Height);

        _vm.IsSidebarOpen = state.SidebarOpen;
        _vm.IsInspectorOpen = state.InspectorOpen;
        _vm.IsLogsDrawerOpen = state.LogsDrawerOpen;
        _vm.LogsDrawerHeight = Math.Clamp(state.LogsDrawerHeight <= 0 ? 210 : state.LogsDrawerHeight, 120, 480);

        if (state.X.HasValue && state.Y.HasValue && IsPositionVisibleOnAnyScreen(state.X.Value, state.Y.Value))
        {
            WindowStartupLocation = WindowStartupLocation.Manual;
            Position = new PixelPoint(state.X.Value, state.Y.Value);
            _lastNormalPosition = Position;
        }
        else
        {
            WindowStartupLocation = WindowStartupLocation.CenterScreen;
        }

        if (state.IsMaximized)
        {
            Opened += (_, _) => WindowState = WindowState.Maximized;
        }
    }

    private bool IsPositionVisibleOnAnyScreen(int x, int y)
    {
        try
        {
            var screens = Screens?.All;
            if (screens is null || screens.Count == 0)
            {
                return false;
            }

            foreach (var screen in screens)
            {
                var area = screen.WorkingArea;
                if (x >= area.X - 80 && x <= area.Right - 120 && y >= area.Y - 40 && y <= area.Bottom - 80)
                {
                    return true;
                }
            }
        }
        catch
        {
            // Fallback ke CenterScreen jika enumerasi monitor gagal
        }

        return false;
    }

    private void CaptureNormalBounds()
    {
        if (WindowState == WindowState.Normal)
        {
            _lastNormalPosition = Position;
            if (Width >= MinWidth && Height >= MinHeight)
            {
                _lastNormalSize = new Size(Width, Height);
            }
        }
    }

    private void MainWindow_OnClosing(object? sender, WindowClosingEventArgs e)
    {
        try
        {
            CaptureNormalBounds();
            _storage.SaveWindowState(new WindowStateData
            {
                Width = _lastNormalSize.Width,
                Height = _lastNormalSize.Height,
                X = _lastNormalPosition.X,
                Y = _lastNormalPosition.Y,
                IsMaximized = WindowState == WindowState.Maximized,
                SidebarOpen = _vm.IsSidebarOpen,
                InspectorOpen = _vm.IsInspectorOpen,
                LogsDrawerOpen = _vm.IsLogsDrawerOpen,
                LogsDrawerHeight = _vm.LogsDrawerHeight
            });
            _storage.SaveSettings(_vm.BuildSettingsSnapshot());
        }
        catch
        {
            // Jangan blokir penutupan aplikasi jika tulis state gagal
        }
        finally
        {
            _vm.FilteredLogs.CollectionChanged -= FilteredLogs_OnCollectionChanged;
            _vm.SmoothAnimationsChanged -= ApplySmoothAnimationClass;
        }
    }

    private void SyncWindowChromeState()
    {
        var isMax = WindowState == WindowState.Maximized;
        if (ResizeBorderOverlay is not null)
        {
            ResizeBorderOverlay.IsVisible = !isMax;
        }

        if (OuterChromeBorder is not null)
        {
            OuterChromeBorder.BorderThickness = isMax ? new Thickness(0) : new Thickness(1);
        }

        if (MaximizeButtonIcon is not null)
        {
            MaximizeButtonIcon.IconName = isMax ? "copy-01" : "square";
        }

        if (MaximizeButton is not null)
        {
            ToolTip.SetTip(MaximizeButton, isMax ? "Restore Down" : "Maximize");
        }
    }

    private void ResizeEdge_OnPointerPressed(object? sender, PointerPressedEventArgs e)
    {
        if (WindowState == WindowState.Maximized || !e.GetCurrentPoint(this).Properties.IsLeftButtonPressed)
        {
            return;
        }

        if (sender is Control { Tag: string edgeTag } && Enum.TryParse<WindowEdge>(edgeTag, out var edge))
        {
            BeginResizeDrag(edge, e);
            e.Handled = true;
        }
    }

    private void LogsSplitter_OnPointerPressed(object? sender, PointerPressedEventArgs e)
    {
        if (!e.GetCurrentPoint(this).Properties.IsLeftButtonPressed || sender is not IInputElement element)
        {
            return;
        }

        _isDraggingLogsSplitter = true;
        _logsDragStartPoint = e.GetPosition(this);
        _logsDragStartHeight = _vm.LogsDrawerHeight;
        e.Pointer.Capture(element);
        e.Handled = true;
    }

    private void LogsSplitter_OnPointerMoved(object? sender, PointerEventArgs e)
    {
        if (!_isDraggingLogsSplitter)
        {
            return;
        }

        var current = e.GetPosition(this);
        var deltaY = _logsDragStartPoint.Y - current.Y;
        var maxDrawerHeight = Math.Max(160, Bounds.Height - 280);
        _vm.LogsDrawerHeight = Math.Clamp(_logsDragStartHeight + deltaY, 120, Math.Min(520, maxDrawerHeight));
        e.Handled = true;
    }

    private void LogsSplitter_OnPointerReleased(object? sender, PointerReleasedEventArgs e)
    {
        if (!_isDraggingLogsSplitter)
        {
            return;
        }

        _isDraggingLogsSplitter = false;
        e.Pointer.Capture(null);
        e.Handled = true;
    }

    private void InspectorSplitter_OnPointerPressed(object? sender, PointerPressedEventArgs e)
    {
        if (!e.GetCurrentPoint(this).Properties.IsLeftButtonPressed || sender is not IInputElement element)
        {
            return;
        }

        _isDraggingInspectorSplitter = true;
        _inspectorDragStartPoint = e.GetPosition(this);
        _inspectorDragStartWidth = _vm.InspectorWidth;
        e.Pointer.Capture(element);
        e.Handled = true;
    }

    private void InspectorSplitter_OnPointerMoved(object? sender, PointerEventArgs e)
    {
        if (!_isDraggingInspectorSplitter)
        {
            return;
        }

        var current = e.GetPosition(this);
        var deltaX = _inspectorDragStartPoint.X - current.X;
        var sidebarAllowance = _vm.IsSidebarOpen ? 226 : 0;
        var maxInspectorWidth = Math.Max(260, Bounds.Width - sidebarAllowance - 440);
        _vm.InspectorWidth = Math.Clamp(_inspectorDragStartWidth + deltaX, 250, Math.Min(500, maxInspectorWidth));
        e.Handled = true;
    }

    private void InspectorSplitter_OnPointerReleased(object? sender, PointerReleasedEventArgs e)
    {
        if (!_isDraggingInspectorSplitter)
        {
            return;
        }

        _isDraggingInspectorSplitter = false;
        e.Pointer.Capture(null);
        e.Handled = true;
    }

    private void FilteredLogs_OnCollectionChanged(object? sender, NotifyCollectionChangedEventArgs e)
    {
        if (e.Action != NotifyCollectionChangedAction.Add || _vm.FilteredLogs.Count == 0)
        {
            return;
        }

        if (!string.IsNullOrWhiteSpace(_vm.LogSearchQuery))
        {
            return;
        }

        var lastItem = _vm.FilteredLogs[^1];
        if (_vm.IsLogsDrawerOpen && DrawerLogsListBox is { SelectedItem: null })
        {
            DrawerLogsListBox.ScrollIntoView(lastItem);
        }

        if (_vm.IsLogsSection && FullLogsListBox is { SelectedItem: null })
        {
            FullLogsListBox.ScrollIntoView(lastItem);
        }
    }

    private void TitleBar_OnPointerPressed(object? sender, PointerPressedEventArgs e)
    {
        if (e.GetCurrentPoint(this).Properties.IsLeftButtonPressed)
        {
            BeginMoveDrag(e);
        }
    }

    private void TitleBar_OnDoubleTapped(object? sender, TappedEventArgs e)
    {
        if (e.Source is Visual v)
        {
            for (var current = v; current is not null; current = current.GetVisualParent())
            {
                if (current is Button)
                {
                    return;
                }
            }
        }

        ToggleMaximize();
    }

    private void Minimize_OnClick(object? sender, RoutedEventArgs e)
    {
        WindowState = WindowState.Minimized;
    }

    private void MaximizeRestore_OnClick(object? sender, RoutedEventArgs e)
    {
        ToggleMaximize();
    }

    private void ToggleMaximize()
    {
        WindowState = WindowState == WindowState.Maximized
            ? WindowState.Normal
            : WindowState.Maximized;
    }

    private void Close_OnClick(object? sender, RoutedEventArgs e)
    {
        Close();
    }

    private async void ImportFile_OnClick(object? sender, RoutedEventArgs e)
    {
        var files = await StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions
        {
            Title = "Import Email List (TXT, CSV, JSON)",
            AllowMultiple = false,
            FileTypeFilter =
            [
                new FilePickerFileType("Email Lists (*.txt, *.csv, *.json)") { Patterns = ["*.txt", "*.csv", "*.json"] },
                FilePickerFileTypes.All
            ]
        });

        var file = files.FirstOrDefault();
        var path = file?.TryGetLocalPath();
        if (!string.IsNullOrWhiteSpace(path))
        {
            await _vm.ImportFileAsync(path);
        }
    }

    private async void PasteClipboard_OnClick(object? sender, RoutedEventArgs e)
    {
        if (_vm.IsRunning)
        {
            _vm.ShowToast("Validation active", "Stop the active validation run before pasting new emails.", ToastKind.Warning);
            return;
        }

        if (Clipboard is null)
        {
            return;
        }

        var text = await Clipboard.TryGetTextAsync();
        if (string.IsNullOrWhiteSpace(text))
        {
            _vm.ShowToast("Clipboard empty", "No text found in clipboard to paste.", ToastKind.Warning);
            return;
        }

        _vm.BulkInputText = string.IsNullOrWhiteSpace(_vm.BulkInputText)
            ? text.Trim()
            : _vm.BulkInputText.TrimEnd() + Environment.NewLine + text.Trim();

        _vm.ShowToast("Pasted from clipboard", "Appended email addresses into bulk input.", ToastKind.Info);
    }

    private async void CopySelectedEmail_OnClick(object? sender, RoutedEventArgs e)
    {
        var email = _vm.SelectedResult?.Email;
        if (string.IsNullOrWhiteSpace(email) || Clipboard is null)
        {
            return;
        }

        await Clipboard.SetTextAsync(email);
        _vm.ShowToast("Copied", $"Copied '{email}' to clipboard.", ToastKind.Success);
    }

    private void MainWindow_OnKeyDown(object? sender, KeyEventArgs e)
    {
        if (e.Key == Key.Escape)
        {
            if (_vm.IsConfirmModalOpen)
            {
                _vm.ConfirmModalCancelCommand.Execute(null);
                e.Handled = true;
            }
            else if (_vm.IsAboutModalOpen)
            {
                _vm.CloseAboutModalCommand.Execute(null);
                e.Handled = true;
            }
            return;
        }

        if (e.KeyModifiers.HasFlag(KeyModifiers.Control))
        {
            switch (e.Key)
            {
                case Key.B:
                    _vm.ToggleSidebarCommand.Execute(null);
                    e.Handled = true;
                    break;
                case Key.I:
                    _vm.ToggleInspectorCommand.Execute(null);
                    e.Handled = true;
                    break;
                case Key.J:
                    _vm.ToggleLogsDrawerCommand.Execute(null);
                    e.Handled = true;
                    break;
            }
        }
    }
}
