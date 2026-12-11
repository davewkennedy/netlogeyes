using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using NetLogEyes.App.ViewModels;

namespace NetLogEyes.App.Views;

public partial class IpAddressesView : UserControl
{
    public IpAddressesView() => InitializeComponent();

    // With Mask IP addresses on, the address box shows the masked form until
    // it has the focus (David, 2026-12-11). The swap happens here, before any
    // key reaches the box, so nothing typed is lost; the caret goes to the
    // end, since where the click landed was in the masked text.
    private void DraftAddress_GotFocus(object? sender, GotFocusEventArgs e)
    {
        if (DataContext is not IpAddressesViewModel vm || sender is not TextBox box) return;
        bool wasMasked = vm.DraftAddressMasked;
        vm.DraftAddressFocus(true);
        if (wasMasked)
        {
            box.Text = vm.DraftAddressText;   // now, not when the binding gets round to it
            box.CaretIndex = box.Text?.Length ?? 0;
            box.ClearSelection();
        }
    }

    private void DraftAddress_LostFocus(object? sender, RoutedEventArgs e)
    {
        if (DataContext is IpAddressesViewModel vm) vm.DraftAddressFocus(false);
    }
}
