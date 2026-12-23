using System.Runtime.InteropServices;

namespace Zelyonka.Windows;

// Only used by the per-connection broker. Pin both DLLs before loading any code.
internal sealed class NativeTun : IAsyncDisposable
{
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int Run([MarshalAs(UnmanagedType.LPUTF8Str)] string args, ushort mtu, byte packetInfo);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int Stop();
    private readonly nint driver, module;
    private readonly Stop stop;
    private readonly Task<int> run;
    public bool Exited => run.IsCompleted;

    internal NativeTun(CoreKit kit, AlternateTun plan)
    {
        const DllImportSearchPath paths = DllImportSearchPath.UseDllDirectoryForDependencies | DllImportSearchPath.System32;
        var assembly = typeof(NativeTun).Assembly;
        driver = NativeLibrary.Load(kit.Location(CoreKit.Wintun), assembly, paths);
        try
        {
            module = NativeLibrary.Load(kit.Location(CoreKit.Tun2Proxy), assembly, paths);
            var start = Marshal.GetDelegateForFunctionPointer<Run>(NativeLibrary.GetExport(module, "tun2proxy_run_with_cli_args"));
            stop = Marshal.GetDelegateForFunctionPointer<Stop>(NativeLibrary.GetExport(module, "tun2proxy_stop"));
            run = Task.Factory.StartNew(() => start(plan.NativeArgs!, plan.Mtu, 0), CancellationToken.None,
                TaskCreationOptions.LongRunning, TaskScheduler.Default);
        }
        catch
        {
            if (module != 0) NativeLibrary.Free(module);
            NativeLibrary.Free(driver);
            throw;
        }
    }

    public async ValueTask DisposeAsync()
    {
        // A cancellation can race creation of the library's per-run stop token.
        for (int i = 0; i < 50 && !run.IsCompleted; i++)
        {
            if (stop() == 0) break;
            await Task.Delay(50).ConfigureAwait(false);
        }
        try { await run.WaitAsync(TimeSpan.FromSeconds(10)).ConfigureAwait(false); }
        catch (TimeoutException)
        {
            throw new ClientException("tun2proxy не подтвердил остановку. Проверьте адаптер Windows.", false);
        }
        finally
        {
            if (run.IsCompleted)
            {
                NativeLibrary.Free(module);
                NativeLibrary.Free(driver);
            }
        }
    }
}
