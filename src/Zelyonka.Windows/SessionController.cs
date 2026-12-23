using System.Buffers.Binary;
using System.Diagnostics;
using System.IO.Pipes;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Zelyonka.Windows;

internal sealed record SessionStatus(ConnectionStage Stage, string Caption, string? Error = null, Guid? ProfileId = null,
    AccessMode Access = AccessMode.Adapter, int Port = 0, DateTimeOffset? Since = null, WfpProblem? FilterError = null)
{
    internal bool Busy => ProfileId.HasValue;
    // Local readiness alone does not establish an Internet route.
    internal string Display => Stage != ConnectionStage.Running ? Caption : Access switch
    {
        AccessMode.Adapter => "Адаптер активен",
        AccessMode.SystemProxy => "Прокси включён",
        _ => "Прокси запущен"
    };
}

internal sealed class SessionController : IDisposable
{
    internal event Action? Changed;
    private readonly object gate = new();
    private CancellationTokenSource? active;
    private Task? pending;
    private bool disposed;
    // IPC runs on the pool. Publish all related values in a single reference
    // so the UI never reads a torn Guid or a half-updated DateTimeOffset.
    private volatile SessionStatus current = new(ConnectionStage.Idle, "Отключено");
    internal SessionStatus Status => current;
    internal bool Busy => current.Busy;
    internal Guid? ProfileId => current.ProfileId;
    internal SessionRequest? RunningRequest { get { lock (gate) return runningRequest; } }
    private SessionRequest? runningRequest;
    internal bool RecoverProxy() => SystemProxy.Recover();

    internal void Start(SessionRequest request)
    {
        lock (gate)
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            if (active != null)
                throw new ClientException("Уже есть активное подключение.");
            active = new CancellationTokenSource();
            runningRequest = request;
            var token = active.Token;
            current = new(ConnectionStage.Starting, "Подготовка", null, request.Profile.Id,
                request.Profile.Access, request.Settings.LocalPort);
            pending = Task.Run(() => Run(request, token));
        }
        Changed?.Invoke();
    }
    private async Task Run(SessionRequest request, CancellationToken token)
    {
        string? problem = null;
        WfpProblem? filterError = null;
        try
        {
            var final = await Exchange(request, Update, token);
            problem = final.Problem;
            filterError = final.FilterError;
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
        catch (Exception ex) { problem = Feedback.Explain(ex); }
        finally
        {
            lock (gate)
            {
                active?.Dispose();
                active = null;
                runningRequest = null;
                current = new(problem == null ? ConnectionStage.Idle : ConnectionStage.Failed, "Отключено", problem,
                    FilterError: filterError ?? current.FilterError);
            }
            Changed?.Invoke();
        }
    }

    private void Update(SessionReply message)
    {
        lock (gate)
        {
            if (active == null || active.IsCancellationRequested && message.Stage != ConnectionStage.Stopping)
                return;
            current = current with
            {
                Stage = message.Stage,
                Caption = message.Caption,
                Error = message.Problem,
                FilterError = message.FilterError,
                Since = message.Stage == ConnectionStage.Running ? current.Since ?? DateTimeOffset.UtcNow : null
            };
        }
        Changed?.Invoke();
    }

    internal void Stop()
    {
        lock (gate)
        {
            if (active == null || active.IsCancellationRequested)
                return;
            current = current with
            {
                Stage = ConnectionStage.Stopping,
                Caption = "Отключение",
                Since = null,
                Error = null
            };
            active.Cancel();
        }
        Changed?.Invoke();
    }

    internal Task StopAsync()
    {
        Stop();
        lock (gate) return pending ?? Task.CompletedTask;
    }

    internal static async Task<SessionReply> Exchange(SessionRequest data, Action<SessionReply> report, CancellationToken cancel)
    {
        cancel.ThrowIfCancellationRequested();
        var name = Guid.NewGuid().ToString("N");
        using var pipe = new NamedPipeServerStream("zv-session-" + name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte,
            PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly, 8192, 8192);
        using var identity = System.Security.Principal.WindowsIdentity.GetCurrent();
        bool elevated = data.Profile.Access == AccessMode.Adapter && !data.Audit &&
            !new System.Security.Principal.WindowsPrincipal(identity)
                .IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
        var start = new ProcessStartInfo(Path.Combine(AppContext.BaseDirectory, ClientProduct.Executable))
        {
            WorkingDirectory = AppContext.BaseDirectory,
            UseShellExecute = elevated,
            CreateNoWindow = !elevated,
            WindowStyle = ProcessWindowStyle.Hidden,
            ArgumentList = { "--broker", name }
        };
        if (elevated)
            start.Verb = "runas";
        using var handshake = CancellationTokenSource.CreateLinkedTokenSource(cancel);
        handshake.CancelAfter(TimeSpan.FromSeconds(20));
        using var broker = Process.Start(start) ?? throw new ClientException("Помощник подключения недоступен.");
        try
        {
            handshake.Token.ThrowIfCancellationRequested();
            var wait = pipe.WaitForConnectionAsync(handshake.Token);
            if (await Task.WhenAny(wait, broker.WaitForExitAsync(handshake.Token)) != wait)
            {
                handshake.Token.ThrowIfCancellationRequested();
                throw new ClientException("Помощник не смог открыть защищённый канал. Запустите zelenoglasska.exe от своей учётной записи.");
            }
            await wait;
            if (!ChannelIdentity.ClientIs(pipe, broker.Id))
                throw new ClientException("Идентификатор помощника не совпал.");
            var packet = ProfileVault.Protect(data);
            try
            {
                if (packet.Length > 4_194_304)
                    throw new ClientException("Набор параметров превышает лимит сеанса.");
                var prefix = new byte[4];
                BinaryPrimitives.WriteInt32LittleEndian(prefix, packet.Length);
                await pipe.WriteAsync(prefix, handshake.Token);
                await pipe.WriteAsync(packet, handshake.Token);
                await pipe.FlushAsync(handshake.Token);
            }
            finally { CryptographicOperations.ZeroMemory(packet); }
            using var reader = new StreamReader(pipe, new UTF8Encoding(false, true), false, 4096, true);
            using var exitTimeout = new CancellationTokenSource();
            using var startup = new CancellationTokenSource(TimeSpan.FromMinutes(3));
            using var read = CancellationTokenSource.CreateLinkedTokenSource(exitTimeout.Token, startup.Token);
            var receive = read.Token;
            // A cancellation can be raised on the WPF dispatcher while the
            // helper is busy. Never perform synchronous pipe I/O on that thread.
            async Task RequestStop()
            {
                try { await pipe.WriteAsync(new byte[1], exitTimeout.Token).ConfigureAwait(false); }
                catch (Exception ex) when (ex is IOException or OperationCanceledException or InvalidOperationException) { }
            }
            using var stop = cancel.Register(() =>
            {
                exitTimeout.CancelAfter(TimeSpan.FromSeconds(15));
                _ = RequestStop();
            });
            while (true)
            {
                string? line;
                try { line = await reader.ReadLineAsync(receive); }
                catch (OperationCanceledException) when (startup.IsCancellationRequested && !cancel.IsCancellationRequested)
                {
                    if (data.Profile.Access != AccessMode.Adapter || data.Rules.OnFailure == FailPolicy.Off || data.Audit)
                        throw new ClientException("Превышено время запуска подключения.");
                    // Closing IPC here would discard an active WFP session.
                    report(new(ConnectionStage.Repair, "Запуск затянулся", "Для завершения нажмите «Отключить»."));
                    receive = exitTimeout.Token;
                    continue;
                }
                if (line == null) break;
                if (line.Length > 4096)
                    throw new ClientException("Неизвестный ответ помощника.");
                var update = JsonSerializer.Deserialize<SessionReply>(line) ?? throw new ClientException("Пустой ответ помощника.");
                if (update.Stage is ConnectionStage.Idle or ConnectionStage.Checked or ConnectionStage.Failed)
                    return update;
                if (update.Stage is ConnectionStage.Running or ConnectionStage.Repair)
                    startup.CancelAfter(Timeout.Infinite);
                if (!cancel.IsCancellationRequested)
                    report(update);
            }
            if (cancel.IsCancellationRequested)
                return new(ConnectionStage.Idle, "Отключено");
            throw new ClientException("Помощник подключения завершил работу. Проверьте параметры сети.");
        }
        catch (OperationCanceledException) when (!cancel.IsCancellationRequested && handshake.IsCancellationRequested)
        {
            throw new ClientException("Превышено время ожидания помощника подключения.");
        }
        finally
        {
            pipe.Close();
            if (!broker.HasExited)
            {
                using var finish = new CancellationTokenSource(TimeSpan.FromSeconds(15));
                try
                {
                    await broker.WaitForExitAsync(finish.Token);
                }
                catch (OperationCanceledException)
                {
                    report(new(ConnectionStage.Stopping, "Ожидаем завершения помощника"));
                    await broker.WaitForExitAsync();
                }
            }
            if (!data.Audit && data.Profile.Access == AccessMode.SystemProxy)
                SystemProxy.Recover();
            if (broker.ExitCode == Broker.EmergencyExit)
                throw new ClientException("Помощник превысил время остановки. Проверьте сетевые параметры Windows.", false);
        }
    }
    public void Dispose()
    {
        lock (gate)
        {
            if (disposed) return;
            disposed = true;
        }
        Stop();
        try
        {
            pending?.Wait(TimeSpan.FromSeconds(12));
        }
        catch (AggregateException) { }
    }
}
