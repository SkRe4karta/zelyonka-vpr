using Zelyonka.Core;

namespace Zelyonka.Windows;

internal enum WfpStep
{
    Open, Begin, Commit, Sublayer, DefaultBlock, Loopback, Dhcp, Discovery, AppPath,
    Core, Conference, Dns, Quic, ExcludedApp, ExcludedNetwork, ResolveAdapter, Attach, Detach
}

// Allowlisted diagnostic fields can cross the broker boundary without disclosing
// a path, IP address, profile name, adapter alias or a raw exception message.
internal sealed record WfpProblem(uint Code, WfpStep Step, int Family)
{
    internal string Summary()
    {
        string action = Step switch
        {
            WfpStep.Open => "открытие сеанса",
            WfpStep.Begin => "начало транзакции",
            WfpStep.Commit => "применение фильтров",
            WfpStep.Sublayer => "создание подуровня",
            WfpStep.DefaultBlock => "базовая блокировка",
            WfpStep.Loopback => "локальные соединения",
            WfpStep.Dhcp => "DHCP",
            WfpStep.Discovery => "обнаружение соседей",
            WfpStep.AppPath => "определение приложения",
            WfpStep.Core => "правило для ядра VPN",
            WfpStep.Conference => "правило для olcRTC",
            WfpStep.Dns => "правило DNS",
            WfpStep.Quic => "правило QUIC",
            WfpStep.ExcludedApp => "исключение для приложения",
            WfpStep.ExcludedNetwork => "исключение для сети",
            WfpStep.ResolveAdapter => "поиск адаптера",
            WfpStep.Attach => "привязка адаптера",
            WfpStep.Detach => "снятие фильтров адаптера",
            _ => "сетевой фильтр"
        };
        string network = Family is 4 or 6 ? $"IPv{Family} · " : "";
        string reason = Code switch
        {
            0x80320002 => "Windows не распознала условие фильтра",
            5 or 0x80070005 => "Windows отказала в доступе",
            _ => "Windows отклонила операцию"
        };
        return $"WFP · {network}{action}. {reason} (0x{Code:X8}).";
    }
}

internal sealed class WfpException(WfpProblem problem)
    : ClientException(problem.Summary(), canRetry: problem.Code is not (0x80320002 or 5 or 0x80070005))
{
    internal WfpProblem Problem { get; } = problem;
}
