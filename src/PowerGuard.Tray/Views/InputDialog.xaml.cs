using System.Windows;

namespace PowerGuard.Tray.Views;

public partial class InputDialog : Window
{
    public InputDialog(string prompt, string initial, string hint = "")
    {
        InitializeComponent();
        Prompt.Text = prompt;
        Value.Text = initial;
        Hint.Text = hint;
        Loaded += (_, _) => { Value.Focus(); Value.SelectAll(); };
    }

    public string Result => Value.Text.Trim();

    public static string? Ask(string prompt, string initial, string hint = "")
    {
        var d = new InputDialog(prompt, initial, hint);
        return d.ShowDialog() == true ? d.Result : null;
    }

    private void OnOk(object sender, RoutedEventArgs e) => DialogResult = true;
}
