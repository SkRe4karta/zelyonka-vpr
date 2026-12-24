using System.Net.NetworkInformation;

namespace Zelyonka.Windows;

internal static class AdapterSlot
{
    // .NET can enumerate a Wintun PnP entry after both IP stacks are gone.
    // Only ignore our own retired alias. Never remove an adapter or take over
    // a disconnected interface that still has an IP binding.
    internal static bool Retired(string name, string description, OperationalStatus status,
        NetworkInterfaceType type, bool ipv4, bool ipv6) =>
        status == OperationalStatus.Down && (int)type == 53 /* IF_TYPE_PROP_VIRTUAL */ &&
        !ipv4 && !ipv6 && name.Length == 15 && name.StartsWith("zv", StringComparison.Ordinal) &&
        name[2..].All(char.IsAsciiHexDigit) &&
        (OwnedDescription(description, ClientProduct.Title) || OwnedDescription(description, "zelyonka vpr"));

    private static bool OwnedDescription(string description, string product) =>
        description.Equals(product + " Tunnel", StringComparison.OrdinalIgnoreCase) ||
        description.StartsWith(product + " Tunnel #", StringComparison.OrdinalIgnoreCase);

    internal static bool Retired(NetworkInterface n) => Retired(n.Name, n.Description, n.OperationalStatus,
        n.NetworkInterfaceType, n.Supports(NetworkInterfaceComponent.IPv4), n.Supports(NetworkInterfaceComponent.IPv6));
}
