using Avalonia.Media;

namespace CheckUS.App.ViewModels;

public enum ToastKind
{
    Info,
    Success,
    Warning,
    Error
}

/// <summary>
/// Model notifikasi in-app toast bergaya GitHub Dark (tanpa MessageBox OS).
/// </summary>
public sealed class ToastItemViewModel
{
    public string Id { get; } = Guid.NewGuid().ToString("N")[..8];
    public string Title { get; }
    public string Message { get; }
    public ToastKind Kind { get; }
    public string IconName { get; }
    public IBrush AccentBrush { get; }
    public IBrush BorderBrush { get; }

    public ToastItemViewModel(string title, string message, ToastKind kind)
    {
        Title = title;
        Message = message;
        Kind = kind;

        (IconName, AccentBrush, BorderBrush) = kind switch
        {
            ToastKind.Success => ("checkmark-circle-02", new SolidColorBrush(Color.Parse("#3fb950")), new SolidColorBrush(Color.Parse("#663fb950"))),
            ToastKind.Warning => ("alert-02", new SolidColorBrush(Color.Parse("#e3b341")), new SolidColorBrush(Color.Parse("#66d29922"))),
            ToastKind.Error => ("cancel-circle", new SolidColorBrush(Color.Parse("#f85149")), new SolidColorBrush(Color.Parse("#66f85149"))),
            _ => ("information-circle", new SolidColorBrush(Color.Parse("#58a6ff")), new SolidColorBrush(Color.Parse("#6658a6ff")))
        };
    }
}
