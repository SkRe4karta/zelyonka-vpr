namespace Zelyonka.Core;

public enum RefreshStatus
{
    Success, Denied, Gone, Limited, Timeout, Network, Incompatible, Other
}

public sealed record RefreshEntry(DateTimeOffset Time, bool Automatic, RefreshStatus Status, int Added = 0,
    int Updated = 0, int Archived = 0, int Rejected = 0, int Warnings = 0);

// Do not retain response/error strings, URIs or node data in the history.
public static class RefreshHistory
{
    public const int Limit = 12;

    public static bool Due(Subscription source, DateTimeOffset now)
    {
        if (!source.AutoUpdate)
            return false;
        int hours = Math.Clamp(source.RefreshHours, 1, 168);
        if (source.LastSuccess is { } success && now - success < TimeSpan.FromHours(hours))
            return false;
        var last = source.History.FirstOrDefault();
        if (last == null || last.Status == RefreshStatus.Success)
            return true;
        if (last.Status is RefreshStatus.Denied or RefreshStatus.Gone)
            return false;
        var interval = last.Status is RefreshStatus.Limited or RefreshStatus.Incompatible
            ? TimeSpan.FromHours(hours) : TimeSpan.FromMinutes(30);
        return now - last.Time >= interval;
    }

    private static void Remember(Subscription source, RefreshEntry entry)
    {
        source.History.Insert(0, entry);
        if (source.History.Count > Limit)
            source.History.RemoveRange(Limit, source.History.Count - Limit);
    }

    internal static void Record(Subscription source, bool automatic, UpdateStats stats, int rejected)
    {
        var time = DateTimeOffset.UtcNow;
        source.LastSuccess = time;
        Remember(source, new(time, automatic, RefreshStatus.Success, stats.Added, stats.Updated, stats.Archived, rejected, stats.Warnings));
    }

    public static void Failure(Subscription source, bool automatic, Exception error)
    {
        RefreshStatus status = error switch
        {
            ProviderException e => e.Status,
            OperationCanceledException or TimeoutException => RefreshStatus.Timeout,
            HttpRequestException or System.Net.Sockets.SocketException or IOException => RefreshStatus.Network,
            ClientException => RefreshStatus.Incompatible,
            _ => RefreshStatus.Other
        };
        Remember(source, new(DateTimeOffset.UtcNow, automatic, status));
    }
}

internal sealed class ProviderException(RefreshStatus status, string message) : ClientException(message)
{
    internal RefreshStatus Status { get; } = status;
}
