using System.Reflection;

namespace Zelyonka.Core;

public static class ClientProduct
{
    public const string Title = "zelenoglasska";
    public const string Executable = Title + ".exe";
    public static readonly string Version = typeof(ClientProduct).Assembly
        .GetCustomAttribute<AssemblyInformationalVersionAttribute>()!.InformationalVersion.Split('+')[0];
    public static readonly string Agent = Title + "/" + Version;
}
