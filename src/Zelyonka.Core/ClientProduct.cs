using System.Reflection;

namespace Zelyonka.Core;

public static class ClientProduct
{
    public const string Title = "Zelyonka VPR";
    public const string Executable = "Zelyonka-VPR.exe";
    public static readonly string Version = typeof(ClientProduct).Assembly
        .GetCustomAttribute<AssemblyInformationalVersionAttribute>()!.InformationalVersion.Split('+')[0];
    public static readonly string Agent = "zelyonka-vpr/" + Version;
}
