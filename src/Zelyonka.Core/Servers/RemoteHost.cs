using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Renci.SshNet;
using Renci.SshNet.Common;

namespace Zelyonka.Core;

public enum HostAction
{
    Status, Start, Stop, Restart, ReplaceMeeting
}
public enum GuestTrialAction { Start, Check, Restore }

public static partial class RemoteHost
{
    // Used only by the explicit lab panel. The running image and configuration
    // must match both pins before a transient override can be activated.
    internal static string GuestTrialScript(Profile original, Profile wire, GuestTrialAction action, byte[] config)
    {
        GuestChannel.RequirePair(GuestChannel.Trial(original, wire), wire);
        var template = ProvisionPlan.Resource("guest-trial.sh");
        var rollback = template.Split("<<'ZV_REVERT'\n", StringSplitOptions.None)[1]
            .Split("\nZV_REVERT", StringSplitOptions.None)[0] + "\n";
        string verb = action switch
        {
            GuestTrialAction.Start => "trial", GuestTrialAction.Check => "check",
            GuestTrialAction.Restore => "restore", _ => throw new ClientException("Неизвестная операция стенда.")
        };
        return Script("guest-trial.sh", original.TunnelName, original.Id.ToString("N"), verb,
            CoreKit.Digest(CoreKit.RtcServer).ToLowerInvariant(), CoreKit.Digest(CoreKit.GuestServer).ToLowerInvariant(),
            original.ServiceDigest, ManagedService.Digest(rollback), ManagedService.Hash(config),
            config.Length.ToString(), wire.TunnelName, wire.Port.ToString());
    }

    public static Task<bool> GuestTrialAsync(Server server, string secret, Profile original, Profile wire,
        GuestTrialAction action, CoreKit kit, CancellationToken ct) =>
        WithSession(server, secret, 25, ct, async client =>
        {
            if (original.ServerId != server.Id || wire.ServerId != server.Id)
                throw new ClientException("Профили должны принадлежать этому VPS.");
            var guest = GuestChannel.Trial(original, wire);
            byte[] config = Encoding.UTF8.GetBytes(RtcConfig.Build(guest.Rtc!));
            byte[]? body = null;
            try
            {
                string command = GuestTrialScript(original, wire, action, config);
                if (action == GuestTrialAction.Start)
                {
                    using var file = kit.OpenVerified(CoreKit.GuestServer);
                    file.Position = 0;
                    body = new byte[checked(config.Length + (int)file.Length)];
                    config.CopyTo(body, 0);
                    await file.ReadExactlyAsync(body.AsMemory(config.Length), ct);
                }
                return (await Run(client, command, ct, body)) switch
                {
                    "rtc=temporary" => true,
                    "rtc=original" => false,
                    _ => throw new ClientException("Не удалось определить активное ядро.")
                };
            }
            finally
            {
                CryptographicOperations.ZeroMemory(config);
                if (body != null) CryptographicOperations.ZeroMemory(body);
            }
        });

    public static void ValidateServer(Server server)
    {
        if (!Enum.IsDefined(server.Login))
            throw new ClientException("Выберите способ входа по SSH.");
        server.Name = Validate.Text(server.Name, "Название VPS");
        server.Address = Validate.Host(server.Address);
        server.EndpointOverride = string.IsNullOrWhiteSpace(server.EndpointOverride) ? "" : Validate.Host(server.EndpointOverride);
        Validate.Port(server.Port.ToString());
        server.Username = Validate.Text(server.Username, "Пользователь", 64);
        if (!Regex.IsMatch(server.Username, "^[a-zA-Z_][a-zA-Z0-9_.-]*$"))
            throw new ClientException("Проверьте имя пользователя SSH.");
        if (server.Login == LoginKind.Key && server.KeyPath.Length > 0)
        {
            string key = server.KeyPath.Replace('/', '\\');
            if (key.Length < 4 || !char.IsAsciiLetter(key[0]) || key[1] != ':' || key[2] != '\\' ||
                key.AsSpan(2).Contains(':') || key.IndexOfAny(['*', '?', '"', '|', '<', '>']) >= 0 || key.Any(char.IsControl))
                throw new ClientException("Выберите локальный файл ключа SSH.");
            server.KeyPath = Path.GetFullPath(key);
        }
    }

    private static string Fingerprint(HostKeyEventArgs e) => "SHA256:" + Convert.ToBase64String(SHA256.HashData(e.HostKey)).TrimEnd('=');

    public static async Task<string> ProbeAsync(Server host, int seconds, CancellationToken cancel, LocalBridge? proxy = null)
    {
        ValidateServer(host);
        string? value = null;
        using var auth = new NoneAuthenticationMethod(host.Username);
        var ci = proxy == null ? new ConnectionInfo(host.Address, host.Port, host.Username, auth) :
            new ConnectionInfo(host.Address, host.Port, host.Username, ProxyTypes.Socks5, "127.0.0.1",
                proxy.Port, proxy.User, proxy.Password, auth);
        ci.Timeout = TimeSpan.FromSeconds(Math.Clamp(seconds, 5, 90));
        using var client = new SshClient(ci);
        client.HostKeyReceived += (_, e) => { e.CanTrust = false; value = Fingerprint(e); };
        try
        {
            await client.ConnectAsync(cancel);
        }
        catch (Exception ex) when (ex is SshException or IOException)
        {
            if (value == null)
                throw new ClientException("Не удалось получить отпечаток ключа SSH.");
        }
        cancel.ThrowIfCancellationRequested();
        return value ?? throw new ClientException("Сервер не предоставил ключ SSH.");
    }

    public static Task<bool> VerifyLoginAsync(Server server, SshCredential credential, int seconds, CancellationToken cancel) =>
        WithSession(server, credential, seconds, cancel, _ => Task.FromResult(true));

    private static async Task<T> WithSession<T>(Server server, SshCredential credential, int seconds, CancellationToken cancel, Func<SshClient, Task<T>> action)
    {
        ValidateServer(server);
        if (server.Fingerprint.Length < 16)
            throw new ClientException("Сначала сверьте отпечаток ключа хоста.");
        cancel.ThrowIfCancellationRequested();
        string pinned = server.Fingerprint;
        PrivateKeyFile? file = null;
        try
        {
            var (secret, key) = credential.Open(server);
            try
            {
                if (server.Login == LoginKind.Password && (string.IsNullOrEmpty(secret) || key != null))
                    throw new ClientException("Укажите пароль SSH для текущего сеанса.");
                if (server.Login == LoginKind.Key)
                {
                    if (key == null && !File.Exists(server.KeyPath))
                        throw new ClientException("Выберите файл закрытого ключа SSH.");
                    try
                    {
                        using Stream stream = key != null ? new MemoryStream(key, writable: false) : File.OpenRead(server.KeyPath);
                        if (stream.Length is 0 or > 1024 * 1024)
                            throw new ClientException("Выберите файл закрытого ключа SSH размером до 1 МБ.");
                        file = new PrivateKeyFile(stream, secret.Length == 0 ? null : secret);
                    }
                    catch (Exception e) when (e is not (OutOfMemoryException or ClientException))
                    {
                        throw new ClientException("Не удалось прочитать ключ SSH. Проверьте формат и парольную фразу.");
                    }
                }
            }
            finally { if (key != null) CryptographicOperations.ZeroMemory(key); }
            using AuthenticationMethod auth = file == null ? new PasswordAuthenticationMethod(server.Username, secret) : new PrivateKeyAuthenticationMethod(server.Username, file);
            var connection = new ConnectionInfo(server.Address, server.Port, server.Username, auth) { Timeout = TimeSpan.FromSeconds(Math.Clamp(seconds, 5, 90)) };
            using var client = new SshClient(connection) { KeepAliveInterval = TimeSpan.FromSeconds(15) };
            bool mismatch = false;
            client.HostKeyReceived += (_, e) => { e.CanTrust = Fingerprint(e) == pinned; mismatch = !e.CanTrust; };
            try
            {
                await client.ConnectAsync(cancel);
            }
            catch (Exception) when (mismatch) { throw new ClientException("Ключ SSH изменился. Подключение прервано до передачи данных входа."); }
            return await action(client);
        }
        catch (SshAuthenticationException) { throw new ClientException("Сервер отклонил вход SSH. Проверьте пользователя и способ входа."); }
        catch (SshOperationTimeoutException) { throw new ClientException("Истекло время операции SSH. Перед повтором проверьте статус службы."); }
        catch (SshException) { throw new ClientException("Сеанс SSH прерван. Перед повтором проверьте статус установки."); }
        finally { file?.Dispose(); }
    }

    internal static string Script(string resource, params string[] values)
    {
        // Only fixed templates and typed identifiers reach the remote shell. Keys and configuration use stdin.
        if (values.Any(v => !Regex.IsMatch(v, @"\A[a-z0-9-]{1,64}\z")))
            throw new ClientException("Некорректный параметр установщика.");
        var script = ProvisionPlan.Resource(resource).Replace("@RTC018@", CoreKit.RtcServer018.ToLowerInvariant())
            .Replace("@RTC019@", CoreKit.RtcServer019.ToLowerInvariant())
            .Replace("@RTCRC5@", CoreKit.RtcServerRc5.ToLowerInvariant())
            .Replace("@RTC100@", CoreKit.RtcServer100.ToLowerInvariant());
        if (resource is "check.sh" or "install.sh")
            script = script.Replace("@NFT_PROBE@", ProvisionPlan.Resource("ingress-target.sh").TrimEnd());
        if (resource == "manage.sh")
        {
            script = script.Replace("@GUESTCHECK@", ProvisionPlan.Resource("guest-socket.awk").Trim())
                .Replace("@GUESTRC1@", CoreKit.GuestServerRc1.ToLowerInvariant());
            if (values.ElementAtOrDefault(2) == "members")
                script = script.Replace("@MEMBERS@", ProvisionPlan.Resource("members.py").TrimEnd());
            script = script.Replace("@MEETINGSTATE@", values.ElementAtOrDefault(2) == "status" &&
                values.ElementAtOrDefault(5) == "rtc" ? ProvisionPlan.Resource("members.py").TrimEnd() : "");
        }
        return "if [ \"$(id -u)\" = 0 ]; then set -- /bin/sh; else set -- sudo -n /bin/sh; fi; exec \"$@\" -c '" +
            script.Replace("'", "'\"'\"'") + "' zv " + string.Join(" ", values);
    }
    private static async Task<string> Run(SshClient client, string script, CancellationToken cancel, byte[]? input = null)
    {
        using var cmd = client.CreateCommand(script, Encoding.UTF8);
        cmd.CommandTimeout = TimeSpan.FromSeconds(input == null ? 60 : 600);
        var task = cmd.ExecuteAsync(cancel);
        if (input != null)
        {
            try
            {
                await using var stdin = cmd.CreateInputStream();
                await stdin.WriteAsync(input, cancel);
            }
            catch (Exception) when (task.IsCompleted && !cancel.IsCancellationRequested) { }
        }
        await task;
        if (cmd.ExitStatus != 0)
            throw new ClientException(cmd.ExitStatus switch
            {
                1 or 11 or 127 => "Нужен root или пользователь с sudo без запроса дополнительного пароля.",
                12 => "Нужна Debian 12/13 либо Ubuntu 22.04/24.04/26.04 с systemd.",
                13 => "Эта сборка серверных ядер предназначена для Linux x86-64.",
                14 => "Имя службы, интерфейс или каталог уже занят. Чужие файлы не заменены.",
                15 => "На разделе /etc недостаточно свободного места.",
                16 => "Не найдены системные утилиты tar, sha256sum или flock.",
                17 => "Для безопасной проверки портов и сетей установите iproute2 на VPS.",
                18 => SuggestPort(cmd.Result),
                19 => "На VPS нет маршрута IPv4 по умолчанию.",
                20 => "На VPS недоступен /dev/net/tun.",
                21 => "На VPS уже выполняется другая установка.",
                22 => "Проверка контрольной суммы на VPS не пройдена.",
                23 => "Сервер не смог установить необходимые пакеты через apt.",
                24 => "Служба не запустилась. Проверьте доступность TUN и настройки VPS.",
                25 => "Служба с этим идентификатором отсутствует или не принадлежит профилю.",
                26 => "Не удалось запустить службу после восстановления конфигурации.",
                27 => "Служба не приняла новую встречу. Восстановлены предыдущие параметры.",
                28 => "Обнаружено пересечение сети или изменились маршруты VPS. Проверьте подсеть и повторите проверку.",
                29 => "Режим пересылки IPv4 изменился. Для включения нужна новая проверка VPS.",
                30 => "Конфигурация на VPS была изменена извне. Управление остановлено, файлы сохранены.",
                31 => "Смена встречи прервалась. Перезапустите службу из профиля для сверки настроек.",
                32 => "Служба не подтвердила остановку. Проверьте статус.",
                36 => "Не удалось подтвердить правило nftables. Проверьте таблицу, цепочку и правила на VPS.",
                37 => "Не подтверждён связанный WireGuard. Проверьте службу, конфигурацию и UDP-порт на VPS.",
                38 => "Для кабинета на VPS нужен Python 3 и доступ к systemd.",
                39 => "Изменились данные ключа или адрес занят. Обновите список пользователей.",
                40 => "Не удалось подтвердить применение доступа. Обновите данные по SSH и проверьте службу.",
                41 => "На сервере обнаружена другая версия службы учёта. Файлы не заменены.",
                42 => "Проверьте общую встречу и ключ владельца. Обновите список пользователей по SSH.",
                43 => "Не удалось однозначно определить входную цепочку nftables. Проверьте цепочки IPv4 и наличие Python 3 на VPS.",
                44 => "Служба не подтвердила UDP-порт или правило входящего трафика. Установка отменена.",
                _ => "Удалённая операция не завершилась. Проверьте статус на VPS."
            });
        if (cmd.Result.Length > 524288)
            throw new ClientException("Слишком большой ответ VPS.");
        return cmd.Result.Trim();
    }
    internal static string SuggestPort(string result)
    {
        var m = Regex.Match(result, @"(?m)^suggest=([0-9]{4,5})\r?$");
        return m.Success && int.TryParse(m.Groups[1].Value, out int port) && port is >= 1024 and <= 65535 ?
            $"Порт занят. Вернитесь к параметрам установки и попробуйте свободный порт {port}." : "Порт на VPS занят. Выберите другой.";
    }
    public static Task<HostReport> PreflightAsync(Server server, SshCredential secret, int timeout, ProvisionPlan plan, CancellationToken cancel) =>
        WithSession(server, secret, timeout, cancel, async client => plan.Review(await Run(client, plan.CheckCommand(), cancel)));

    public static Task<ServiceReport> InstallAsync(Server server, SshCredential secret, int timeout, ProvisionPlan plan, HostReport approved, CoreKit kit, CancellationToken cancel) =>
        WithSession(server, secret, timeout, cancel, async client =>
        {
            if (server.Id != plan.Profile.ServerId)
                throw new ClientException("Профиль относится к другому VPS.");
            var current = plan.Review(await Run(client, plan.CheckCommand(), cancel));
            if (current.Summary(plan) != approved.Summary(plan))
                throw new ClientException("Состояние VPS изменилось. Повторите проверку.");
            var data = plan.Package(kit, current);
            try
            {
                string result = await Run(client, plan.InstallCommand(data, current), cancel, data);
                if (result != "zv=installed")
                    throw new ClientException("Сервер не подтвердил установку. Проверьте статус службы в профиле.");
            }
            finally { CryptographicOperations.ZeroMemory(data); }
            // Verify ownership, unit, config and actual service state through
            // the same read-only path used to recover an interrupted install.
            string verify = ManagedService.Command(plan.Profile, HostAction.Status);
            var report = ServiceReport.Parse(await Run(client, verify, cancel));
            if (report.Digest != plan.Profile.ServiceDigest)
                throw new ClientException("Установленная конфигурация не совпадает с планом. Проверьте статус на VPS.");
            return report;
        });

    internal static string IngressScript(string table, string chain)
    {
        if (new[] { table, chain }.Any(s => !Regex.IsMatch(s, @"\A[A-Za-z][A-Za-z0-9_]{0,40}\z")))
            throw new ClientException("Недопустимое имя таблицы или цепочки.");
        return ProvisionPlan.Resource("ingress.py").Replace("@TABLE@", table).Replace("@CHAIN@", chain);
    }

    public static Task<bool> OpenIngressAsync(Server server, string secret, Profile profile, string table, string chain, CancellationToken cancel) =>
        WithSession(server, secret, 25, cancel, async client =>
        {
            if (server.Id != profile.ServerId || profile.PendingInstall || profile.Engine is not (Engine.WireGuard or Engine.AmneziaWG))
                throw new ClientException("Сначала сверьте статус службы.");
            _ = ManagedService.Command(profile, HostAction.Status);
            byte[] helper = Encoding.UTF8.GetBytes(IngressScript(table, chain));
            var command = Script("manage.sh", profile.TunnelName, profile.Id.ToString("N"), "ingress", "none", profile.ServiceDigest,
                profile.Port.ToString(), ManagedService.Hash(helper), ManagedService.Digest(ProvisionPlan.NetworkScript(profile, true)),
                ManagedService.Digest(ProvisionPlan.NetworkScript(profile, false)));
            return await Run(client, command, cancel, helper) == "zv=ingress";
        });

    public static Task<string> FilterMapAsync(Server server, string secret, Profile profile, CancellationToken cancel) =>
        WithSession(server, secret, 25, cancel, async client =>
        {
            if (server.Id != profile.ServerId || profile.PendingInstall)
                throw new ClientException("Сначала сверьте статус службы.");
            _ = ManagedService.Command(profile, HostAction.Status);
            var command = Script("manage.sh", profile.TunnelName, profile.Id.ToString("N"), "filtermap", "none", profile.ServiceDigest);
            string text = await Run(client, command, cancel);
            if (text == "unavailable") return "Нет nftables.";
            if (text.Length > 8192 || text.Split('\n').Any(line =>
                !Regex.IsMatch(line, @"\A(ip|inet) [a-zA-Z0-9_-]{1,48} [a-zA-Z0-9_-]{1,48} (input|forward|output) (accept|drop) -?[0-9]+ [0-9]+ [0-9]+\z")))
                throw new ClientException("Формат списка цепочек не распознан.");
            return text;
        });

    public static Task<int> TestLocalPeerAsync(Server server, string secret, Profile profile, byte[] datagrams, CancellationToken cancel) =>
        WithSession(server, secret, 25, cancel, async client =>
        {
            if (server.Id != profile.ServerId || profile.PendingInstall || profile.PendingMeeting != null ||
                profile.Engine is not (Engine.WireGuard or Engine.AmneziaWG) || datagrams.Length is < 3 or > 18450)
                throw new ClientException("Сначала сверьте статус службы.");
            _ = ManagedService.Command(profile, HostAction.Status);
            var command = Script("manage.sh", profile.TunnelName, profile.Id.ToString("N"), "checklocal",
                "none", profile.ServiceDigest, profile.Port.ToString(System.Globalization.CultureInfo.InvariantCulture));
            var result = await Run(client, command, cancel, datagrams);
            return int.TryParse(result, out int n) && n is >= 0 and <= 4096 ? n :
                throw new ClientException("Нет подтверждения от UDP-службы.");
        });

    public static Task<Dictionary<string, long>> CountersAsync(Server server, string secret, int timeout,
        Profile profile, CancellationToken cancel, bool observeTraffic = false) =>
        WithSession(server, secret, timeout, cancel, async client =>
        {
            if (server.Id != profile.ServerId || profile.PendingInstall || profile.PendingMeeting != null)
                throw new ClientException("Сначала сверьте статус службы.");
            _ = ManagedService.Command(profile, HostAction.Status);
            string expectedServer = "none", expectedClient = "none";
            if (profile.Engine is Engine.WireGuard or Engine.AmneziaWG)
            {
                var config = WireConfig.Parse(profile.Payload);
                expectedServer = Convert.ToHexStringLower(SHA256.HashData(Encoding.ASCII.GetBytes(config.Peers.Single()["PublicKey"])));
                var raw = Convert.FromBase64String(config.Interface["PrivateKey"]);
                try
                {
                    var key = new Org.BouncyCastle.Crypto.Parameters.X25519PrivateKeyParameters(raw, 0).GeneratePublicKey();
                    expectedClient = Convert.ToHexStringLower(SHA256.HashData(Encoding.ASCII.GetBytes(Convert.ToBase64String(key.GetEncoded()))));
                }
                finally { CryptographicOperations.ZeroMemory(raw); }
            }
            var command = profile.Rtc is { Guest: true, WireProfileId: Guid peer } rtc && profile.Engine == Engine.OlcRtc
                ? Script("manage.sh", profile.TunnelName, profile.Id.ToString("N"), "guest-path", "none",
                    profile.ServiceDigest, "zv" + peer.ToString("N")[..13], rtc.WirePort.ToString(System.Globalization.CultureInfo.InvariantCulture),
                    CoreKit.Digest(CoreKit.GuestServer).ToLowerInvariant(), CoreKit.GuestServerV1.ToLowerInvariant(),
                    CoreKit.GuestServerV2.ToLowerInvariant())
                : Script("manage.sh", profile.TunnelName, profile.Id.ToString("N"),
                    observeTraffic ? "observe" : "counters", "none", profile.ServiceDigest,
                    expectedServer, expectedClient, profile.Port.ToString(System.Globalization.CultureInfo.InvariantCulture));
            var result = new Dictionary<string, long>();
            foreach (string row in (await Run(client, command, cancel)).Split('\n'))
            {
                var pair = row.Split('=');
                if (pair.Length != 2 || pair[0] is not ("restarts" or "rx" or "tx" or "INPUT" or "FORWARD" or
                    "INPUT_rules" or "FORWARD_rules" or "nat" or "nat_rules" or "handshake" or "in_bytes" or "out_bytes" or
                    "tcp" or "udp" or "port" or "endpoint" or "server_ok" or "peer_ok" or "udp_in" or "udp_out" or
                    "trace_samples" or "trace_tx" or "trace_rx" or "enabled" or "wire_enabled" or "guest_socket" or
                    "nft_in" or "nft_drop" or "nft_out" or "nft_dropout" or "nft_forward" or
                    "legacy_drop" or "legacy_deny" or "nft_deny" or "policy_rules" or "udp_errors" or "bound" or
                    "input_bytes" or "checksum_errors" or "rx_errors") ||
                    !long.TryParse(pair[1], out long count) || count < 0 || !result.TryAdd(pair[0], count))
                    throw new ClientException("VPS не подтвердил счётчики службы.");
            }
            return result;
        });

    public static Task<ServiceReport> ManageAsync(Server server, SshCredential secret, int timeout, Profile profile, HostAction action, CancellationToken cancel) =>
        WithSession(server, secret, timeout, cancel, async client =>
        {
            if (profile.ServerId != server.Id)
                throw new ClientException("Эта служба не принадлежит выбранному VPS.");
            string command = ManagedService.Command(profile, action);
            byte[]? body = null;
            try
            {
                if (action == HostAction.ReplaceMeeting)
                {
                    var meeting = profile.PendingMeeting!;
                    body = Encoding.UTF8.GetBytes(ManagedService.Config(meeting.Settings));
                    if (ManagedService.Hash(body) != meeting.Digest)
                        throw new ClientException("Параметры встречи изменились.");
                }
                return ServiceReport.Parse(await Run(client, command, cancel, body));
            }
            finally { if (body != null) CryptographicOperations.ZeroMemory(body); }
        });
}
