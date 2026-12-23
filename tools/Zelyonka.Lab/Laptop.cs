using System.Diagnostics;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Renci.SshNet;
using Renci.SshNet.Common;
using Zelyonka.Windows;

namespace Zelyonka.Lab;

// Only fixed tests can run. SSH authenticates the host
// before supplying the identity. No scripts, paths or hosts come from HTTP.
internal sealed class Laptop
{
    private readonly string host, pin, machine, user, keyFile, zip, hash, server, directory;
    private string? knownHost;

    internal Laptop(IPAddress laptop, IPAddress vps, string fingerprint, Dictionary<string, string> cli)
    {
        host = laptop.ToString();
        server = vps.ToString();
        pin = fingerprint;
        machine = cli["--computer"];
        user = cli["--user"];
        keyFile = Path.GetFullPath(cli["--key"]);
        zip = Path.GetFullPath(cli["--zip"]);
        hash = cli["--sha"].ToLowerInvariant();
        if (pin == "" || !Regex.IsMatch(Path.GetFileName(zip), @"\A[A-Za-z0-9_-][A-Za-z0-9_.-]*\.zip\z") ||
            !Regex.IsMatch(machine, @"\A[A-Za-z0-9-]{1,63}\z") ||
            !Regex.IsMatch(user, @"\A[A-Za-z0-9_.-]{1,64}\z") || !Regex.IsMatch(hash, @"\A[a-f0-9]{64}\z") ||
            laptop.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork || IPAddress.IsLoopback(laptop) ||
            !new[] { "192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12" }.Any(n => IPNetwork.Parse(n).Contains(laptop)))
            throw new ArgumentException("Expected private LAN address, computer, user, SSH pin and ZIP hash");
        _ = ProfileVault.Lab(server);
        directory = "zelyonka-lab-" + hash[..12];
    }

    private async Task Connect(BaseClient client, CancellationToken ct)
    {
        bool changed = false;
        client.HostKeyReceived += (_, e) =>
        {
            string key = "SHA256:" + Convert.ToBase64String(SHA256.HashData(e.HostKey)).TrimEnd('=');
            e.CanTrust = key == pin && e.HostKeyName == "ssh-ed25519";
            changed = !e.CanTrust;
            if (e.CanTrust) knownHost = host + " ssh-ed25519 " + Convert.ToBase64String(e.HostKey);
        };
        client.ConnectionInfo.Timeout = TimeSpan.FromSeconds(15);
        try { await client.ConnectAsync(ct); }
        catch (Exception) when (changed) { throw new ClientException("Ключ ноутбука изменился. Вход отменён."); }
        catch (SshAuthenticationException) { throw new ClientException("Ноутбук не принял ключ стенда."); }
    }

    private static async Task<string> Run(SshClient client, string task, CancellationToken ct, byte[]? body = null)
    {
        // Literal PowerShell source, restricted identifiers and a binary stdin stream.
        // In particular, never interpolate the subscription or profile data.
        using var cmd = client.CreateCommand("powershell.exe -NoLogo -NoProfile -NonInteractive -Command \"" +
            "$ErrorActionPreference='Stop';" + task.ReplaceLineEndings(" ") + "\"");
        cmd.CommandTimeout = TimeSpan.FromSeconds(205);
        var work = cmd.ExecuteAsync(ct);
        if (body != null)
        {
            await using var stdin = cmd.CreateInputStream();
            await stdin.WriteAsync(body, ct);
        }
        await work;
        if (cmd.ExitStatus != 0)
            throw new ClientException(cmd.ExitStatus switch
            {
                11 => "Неверные данные профиля или ошибка передачи по SSH.",
                12 => "Не удалось создать хранилище. Существующие профили не заменены.",
                14 => "Не удалось загрузить подписку на ноутбуке.",
                15 => "Нужны профили тестового VPS на ноутбуке.",
                16 => "Ядро не приняло конфигурацию тестового профиля.",
                17 => "Не удалось открыть канал встречи olcRTC.",
                18 => "Ядро не открыло локальный прокси.",
                19 or 20 => "Не удалось подтвердить ответ HTTPS через туннель.",
                21 => "Получен ответ HTTPS, но выходной IP отличается от адреса VPS.",
                22 => "Истекло время ожидания ответа HTTPS через туннель.",
                23 => "Ошибка проверки защищённого соединения HTTPS.",
                24 or 25 => "Не удалось установить соединение через локальный прокси.",
                26 => "Контрольный HTTPS-сервер вернул код ошибки.",
                27 => "Через туннель получен правильный ключ SSH сервера. Выход в интернет через HTTPS пока не подтверждён.",
                28 => "Ключ SSH за туннелем не совпал с закреплённым ключом VPS.",
                31 or 32 or 33 or 34 => "Проверка содержимого сборки не пройдена.",
                36 => "Ошибка проверки WPF. Отчёт сохранён на ноутбуке.",
                37 => "Ошибка проверки локального прокси. Отчёт сохранён на ноутбуке.",
                39 => "Конфигурация встречи отличается. Сверьте профиль ноутбука и VPS.",
                40 => "Для проверки адаптера нужен сеанс администратора.",
                41 => "Сначала отключите другой сеанс клиента на ноутбуке.",
                42 => "Недоступен исходный адрес выхода для сравнения.",
                43 => "Не удалось запустить защищённый адаптер.",
                44 => "Windows не выбрала маршрут через VPN.",
                45 => "Запрос HTTPS через адаптер не прошёл.",
                46 => "Не подтверждены адрес выхода, DNS или состояние сеанса.",
                47 or 48 or 49 => "Проверьте отключение и восстановление сети на ноутбуке.",
                70 => "Профиль гостя не добавлен. Проверьте закреплённый VPS и установленный WireGuard.",
                71 => "Не удалось подтвердить сохранение гостя. Повторите сверку профиля.",
                _ => "Ноутбук остановил проверку · этап " + cmd.ExitStatus
            });
        return cmd.Result.Trim();
    }

    private const string ClientEntry = ClientProduct.Title + "/" + ClientProduct.Executable;
    private string Root => "$d=Join-Path $HOME '" + directory + "'; $z=Join-Path $d 'client.zip';" +
        $"$exe=Join-Path $d '{ClientEntry}';";
    private async Task Upload(string part, CancellationToken ct)
    {
        string trusted = Path.GetTempFileName();
        try
        {
            await File.WriteAllTextAsync(trusted, (knownHost ?? throw new InvalidOperationException()) + "\n", Encoding.ASCII, ct);
            var start = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "OpenSSH", "sftp.exe"))
            {
                UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = Path.GetDirectoryName(zip),
                RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true
            };
            foreach (string arg in new[]
            {
                "-F", "none", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=yes",
                "-o", "GlobalKnownHostsFile=none", "-o", "UserKnownHostsFile=\"" + trusted.Replace('\\', '/') + "\"",
                "-o", "HostKeyAlgorithms=ssh-ed25519", "-o", "ConnectTimeout=15", "-i", keyFile,
                // The Server-only Microsoft MSI may not put this directory on the service PATH.
                "-s", "\"C:/Program Files/OpenSSH/sftp-server.exe\"", "-b", "-", user + "@" + host
            }) start.ArgumentList.Add(arg);
            using var process = Process.Start(start) ?? throw new ClientException("Нет системного клиента SFTP.");
            try
            {
                var output = process.StandardOutput.BaseStream.CopyToAsync(Stream.Null, ct);
                var errors = process.StandardError.BaseStream.CopyToAsync(Stream.Null, ct);
                await process.StandardInput.WriteLineAsync($"put ./{Path.GetFileName(zip)} {directory}/{part}");
                process.StandardInput.Close();
                await process.WaitForExitAsync(ct);
                await Task.WhenAll(output, errors);
                if (process.ExitCode != 0) throw new ClientException("SFTP не подтвердил передачу ZIP.");
            }
            finally { if (!process.HasExited) process.Kill(entireProcessTree: true); }
        }
        finally { File.Delete(trusted); }
    }

    private async Task<Outcome> Copy(SshClient client, CancellationToken ct)
    {
        await using var file = new FileStream(zip, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (Convert.ToHexStringLower(await SHA256.HashDataAsync(file, ct)) != hash)
            throw new ClientException("Контрольная сумма ZIP на ПК не совпала.");
        file.Position = 0;
        var target = await Run(client, Root + """
            if(!(Test-Path -LiteralPath $d)){New-Item -ItemType Directory -Path $d | Out-Null};
            if((Get-Item -LiteralPath $d).Attributes -band [IO.FileAttributes]::ReparsePoint){exit 33};
            if(Test-Path -LiteralPath $z){'existing'}else{'new'}
            """, ct);
        if (target == "new")
        {
            string part = Guid.NewGuid().ToString("N") + ".part";
            await Upload(part, ct);
            string received = await Run(client, Root + $$"""
                $tmp=Join-Path $d '{{part}}';
                if((Get-FileHash -LiteralPath $tmp).Hash -ne '{{hash}}'){exit 31};
                [IO.File]::Move($tmp,$z);'ok'
                """, ct);
            if (received != "ok") throw new ClientException("Ноутбук не подтвердил получение ZIP.");
        }
        else if (target != "existing") throw new ClientException("Не удалось подготовить папку ноутбука.");
        string output = await Run(client, Root + $$"""
            if((Get-FileHash -LiteralPath $z).Hash -ne '{{hash}}'){exit 31};
            if(!(Test-Path -LiteralPath $exe)){Add-Type -AssemblyName System.IO.Compression.FileSystem;
              [IO.Compression.ZipFile]::ExtractToDirectory($z,$d)};
            if(!(Test-Path -LiteralPath $exe -PathType Leaf)){exit 32};
            'ok'
            """, ct);
        if (output != "ok") throw new ClientException("Нет подтверждения распаковки на ноутбуке.");
        return new($"ZIP передан по SSH · SHA-256 совпадает.\nПапка в профиле Windows · {directory}");
    }

    private string CheckFiles => Root + $$"""
        if((Get-FileHash -LiteralPath $z).Hash -ne '{{hash}}'){exit 31};
        Add-Type -AssemblyName System.IO.Compression.FileSystem;
        $archive=[IO.Compression.ZipFile]::OpenRead($z);
        try{
            if(!$archive.GetEntry('{{ClientEntry}}')){exit 32};
            foreach($item in $archive.Entries){
                $dest=Join-Path $d $item.FullName;
                if((Get-Item -LiteralPath $dest).Attributes -band [IO.FileAttributes]::ReparsePoint){exit 33};
                $stream=$item.Open();
                try{$a=(Get-FileHash -InputStream $stream).Hash}finally{$stream.Dispose()};
                if((Get-FileHash -LiteralPath $dest).Hash -ne $a){exit 34}
            }
        }finally{$archive.Dispose()};
        """;

    private async Task<Outcome> Audit(SshClient client, CancellationToken ct)
    {
        var summary = await Run(client, CheckFiles + """
            $outDir=Join-Path $d ('report-'+[guid]::NewGuid().ToString('N'));
            New-Item -ItemType Directory -Path $outDir | Out-Null;
            foreach($mode in @('--audit','--loopback-check')){
                $p=Start-Process -FilePath $exe -ArgumentList ($mode+' '+[char]34+$outDir+[char]34) -WindowStyle Hidden -PassThru;
                if(!$p.WaitForExit(70000)){exit 35};
                if($p.ExitCode -ne 0){if($mode -eq '--audit'){exit 36};exit 37}
            };
            $ui=@(Get-Content -LiteralPath (Join-Path $outDir 'audit.log') | Where-Object {$_ -like 'PASS UI *'}).Count;
            $local=@(Get-Content -LiteralPath (Join-Path $outDir 'loopback.log') | Where-Object {$_ -like 'PASS *'}).Count;
            'OK '+$ui+' '+$local
            """, ct);
        var counts = Regex.Match(summary, @"\AOK ([1-9]\d{0,3}) ([1-9]\d{0,3})\z");
        if (!counts.Success) throw new ClientException("Проверки не вернули итог.");
        return new($"Интерфейс · {counts.Groups[1].Value} проверок\nЛокальный прокси · {counts.Groups[2].Value} проверок\nФайлы сверены с ZIP.");
    }

    private async Task<Outcome> Profiles(SshClient client, string mode, string url, CancellationToken ct)
    {
        bool live = mode.StartsWith("live-", StringComparison.Ordinal);
        if (live) mode = mode[5..];
        string arg = mode switch
        {
            "import" when !live => "--lab-import " + server,
            "guest-import" when !live => "--lab-guest-import " + server,
            "direct-guest" when !live => "--lab-check " + server + " direct-guest",
            "sync" when !live => "--lab-rtc-sync " + server,
            "bridge" when !live => "--lab-bridge " + server + " rtc",
            "transfer" when live => "--lab-transfer " + server + " guest",
            "wg" or "awg" or "rtc" or "xray" or "guest" => (live ? "--lab-adapter " : "--lab-check ") + server + " " + mode,
            _ => throw new ClientException("Нет такой операции.")
        };
        byte[]? data = null;
        if (mode == "sync")
        {
            var profile = ProfileVault.Lab(server).Load().Profiles.Single(p => p.Engine == Engine.OlcRtc && p.Rtc?.Guest != true);
            data = JsonSerializer.SerializeToUtf8Bytes(MeetingTuning.From(profile));
        }
        if (mode == "guest-import")
            data = JsonSerializer.SerializeToUtf8Bytes(LabGuestProfile.From(ProfileVault.Lab(server).Load(), server));
        if (mode == "import")
        {
            var state = ProfileVault.Lab(server).Load();
            if (state.Servers.Count != 1 || state.Servers[0].Address != server ||
                state.Profiles.Count == 0 || state.Profiles.Any(p => !p.Managed || p.PendingInstall || p.PendingMeeting != null))
                throw new ClientException("Сначала проверьте статус установленных служб.");
            data = JsonSerializer.SerializeToUtf8Bytes(new ClientState { Profiles = state.Profiles, Servers = state.Servers });
        }
        if (mode == "xray") data = Encoding.UTF8.GetBytes(Subscriptions.CheckUrl(url).AbsoluteUri);
        try
        {
            var output = await Run(client, CheckFiles + $$"""
                $start=New-Object Diagnostics.ProcessStartInfo;
                $start.FileName=$exe;$start.Arguments='{{arg}}';
                $start.UseShellExecute=$false;$start.CreateNoWindow=$true;$start.RedirectStandardInput=$true;
                $start.RedirectStandardOutput=$true;
                $p=[Diagnostics.Process]::Start($start);
                $reading=$p.StandardOutput.ReadToEndAsync();
                try{ {{(data == null ? "" : "[Console]::OpenStandardInput().CopyTo($p.StandardInput.BaseStream);")}} }
                finally{$p.StandardInput.Close()};
                if(!$p.WaitForExit(184000)){if(!$p.HasExited){$p.Kill()};exit 38};
                if({{(mode == "bridge" ? "$true" : "$false")}}){
                    $summary=$reading.GetAwaiter().GetResult().Trim();
                    if($summary.Length -gt 2048 -or $summary -cnotmatch '^result=[0-9]+( [a-z0-9_]+=[0-9]+)*$' -or
                        !$summary.StartsWith('result='+$p.ExitCode+' ')){exit 38};
                    $summary; exit 0
                };
                if({{(live ? "$true" : "$false")}}){
                    $summary=$reading.GetAwaiter().GetResult().Trim();
                    if($summary.Length -gt 2048 -or $summary -notmatch '^[a-zA-Z0-9_ =\r\n]*$'){exit 38};
                    'result='+$p.ExitCode; $summary; exit 0
                };
                if($p.ExitCode -ne 0){exit $p.ExitCode};
                'ok'
                """, ct, data);
            if (mode == "bridge")
            {
                if (output.Length > 2048 || !Regex.IsMatch(output, @"\Aresult=[0-9]+( [a-z0-9_]+=[0-9]+)*\z"))
                    throw new ClientException("Нет отчёта о канале Телемоста.");
                return new(output, Ok: output.StartsWith("result=0 ", StringComparison.Ordinal));
            }
            if (live)
            {
                if (output.Length > 2100 || !Regex.IsMatch(output, @"\Aresult=[0-9]+[a-zA-Z0-9_ =\r\n]*\z"))
                    throw new ClientException("Нет отчёта о работе адаптера.");
                bool ok = output.StartsWith("result=0\n", StringComparison.Ordinal) || output.StartsWith("result=0\r\n", StringComparison.Ordinal);
                return new(mode.ToUpperInvariant() + " · " + output, Ok: ok && output.Contains("restored=1", StringComparison.Ordinal));
            }
            if (output != "ok") throw new ClientException("Нет подтверждения от ноутбука.");
            return new(mode switch
            {
                "import" => "Тестовые профили переданы по SSH и сохранены через DPAPI на ноутбуке.",
                "guest-import" => "Профиль Телемост + WireGuard проверен и сохранён на ноутбуке. Остальные профили не менялись.",
                "sync" => "Канал Телемоста на ноутбуке совпадает с конфигурацией VPS. Ссылка и ключ сохранены.",
                "xray" => "Первый профиль Xray · получен ответ HTTPS через локальный прокси.",
                _ => $"{mode.ToUpperInvariant()} · получен ответ HTTPS. Внешний IP совпал с VPS."
            });
        }
        finally { if (data != null) CryptographicOperations.ZeroMemory(data); }
    }

    internal async Task<Outcome> Test(string mode, Input input, CancellationToken ct)
    {
        using var key = new PrivateKeyFile(keyFile);
        using var client = new SshClient(host, user, key);
        await Connect(client, ct);
        string who = await Run(client, $"if($env:COMPUTERNAME -ne '{machine}' -or $env:USERNAME -ne '{user}'){{exit 30}};'ok'", ct);
        if (who != "ok") throw new ClientException("Ноутбук не подтвердил имя компьютера и пользователя.");
        return mode switch
        {
            "login" => new("Подтверждены ключ, имя компьютера и пользователь Windows."),
            "copy" => await Copy(client, ct),
            "audit" => await Audit(client, ct),
            _ => await Profiles(client, mode, input.Secret, ct)
        };
    }
}
