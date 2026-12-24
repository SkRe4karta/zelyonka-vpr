namespace Zelyonka.Windows;

internal sealed partial class MainWindow
{
    internal static IEnumerable<(string Name, bool Wide, bool Dark, int Tab, Action<MainWindow> Show)> Scenes()
    {
        yield return ("panorama", true, true, 0, w => w.PreviewServers("FI"));
        yield return ("panorama-small", false, true, 0, w => w.PreviewServers("DE"));
        yield return ("panorama-light", true, false, 0, w => w.PreviewServers("NL"));
        yield return ("table", true, true, 0, w => w.PreviewServers("FI", table: true));
        yield return ("table-small", false, false, 0, w => w.PreviewServers("FR", table: true));
        yield return ("tray", false, true, 0, w =>
        {
            var tray = w.TrayOverview(w.CaptureTray(), _ => { }, CancellationToken.None, () => true, out var tick);
            tick();
            w.PopUp(tray, 364);
        });
        yield return ("import", false, false, 0, w => w.AddProfile(0));
        yield return ("proxy", false, true, 3, w => w.Push(w.ProxySettings));
        yield return ("quick-tun", true, true, 1, w => w.PickTunnel(w.Data.Pick(1)!));
        void DomainExample(MainWindow w, bool edit)
        {
            w.Data.Rules.ApplicationMode = SplitListMode.Only;
            w.Data.Rules.Applications = [@"C:\Apps\Browser.exe"];
            var library = new DomainLibrary(w.Data);
            var draft = w.Data.Copy(w.Data.Rules);
            library.SaveGroups(draft, null, "Работа", new()
            {
                Direct = ["example.org", "office.example.net"], Block = ["ads.example.org"],
                Proxy = ["work.example.org", "docs.example.net", "chat.example.net"]
            });
            library.Publish(w.Data, null, draft);
            w.OpenRules();
            if (edit) w.EditDomainSet(draft, library, null, library.Find(draft.DomainListId), () => { }, 2);
        }
        yield return ("split-lists", true, true, 0, w => DomainExample(w, false));
        yield return ("domain-set", true, true, 0, w => DomainExample(w, true));
        yield return ("compact-domains", false, false, 0, w => DomainExample(w, true));
        yield return ("compact-feed", false, true, 0, w =>
        {
            var source = w.PreviewSubscription();
            w.Data.Selected[0] = w.Data.Profiles.Single(p => p.SubscriptionId == source.Id).Id;
            w.Go(0);
        });
        yield return ("xray-source", true, true, 0, w =>
        {
            var source = w.PreviewSubscription();
            source.Favorite = true;
            w.Data.Selected[0] = w.Data.Profiles.Single(p => p.SubscriptionId == source.Id).Id;
            w.Go(0);
        });
        yield return ("cabinet", true, true, 3, w => w.OpenDemoCabinet());
        yield return ("member", false, true, 3, w => { w.OpenDemoCabinet(); w.OpenMember(w.Data.Servers[0].Id); });
        yield return ("member-wide", true, true, 3, w => { w.OpenDemoCabinet(); w.OpenMember(w.Data.Servers[0].Id); });
        yield return ("member-edit", true, false, 3, w =>
        {
            w.OpenDemoCabinet();
            w.OpenMember(w.Data.Servers[0].Id, w.Data.Users.First(u => u.Name == "Алексей"));
        });
        yield return ("add-vps", true, false, 3, w => w.Keep(() => w.HostForm(null)));
        yield return ("tunnel-wide", true, true, 1, w => w.NewWire(Engine.AmneziaWG));
        yield return ("diagnostics", true, true, 3, w => w.OpenDiagnostics(ComponentInfo.Inspect(w.kit, default)));
        yield return ("sources", true, true, 0, w => { w.PreviewSubscription(); w.Go(0); }
        );
        yield return ("history", false, false, 0, w =>
        {
            var source = w.PreviewSubscription();
            RefreshHistory.Failure(source, true, new TimeoutException());
            w.Push(() => w.RefreshLog(source.Id));
        }
        );
        yield return ("service", true, false, 2, w =>
        {
            var profile = w.Data.Pick(2)!;
            profile.Managed = true;
            w.Manage(profile, HostAction.Status);
        }
        );
        yield return ("new-wire", false, true, 1, w => w.AddProfile(1));
        yield return ("meeting", true, false, 2, w => w.NewRtc());
        yield return ("telemost", false, true, 2, w => w.Keep(() => w.MeetingForm(null, false, telemost: true)));
        yield return ("developer", true, true, 3, w =>
        {
            w.OpenSettings(9);
            for (int i = 0; i < 5; i++) w.VersionTap();
        });
        yield return ("guest", true, true, 2, w => w.Keep(() => w.MeetingForm(null, false, true)));
        yield return ("server", true, true, 1, w => w.Keep(() => w.HostForm(null, new DeployChoice { Engine = Engine.AmneziaWG })));
        yield return ("tunnel", false, false, 1, w => w.NewWire(Engine.AmneziaWG));
        yield return ("profile", false, false, 0, w => w.EditProfile(w.Data.Pick(0)!));
        yield return ("transport", true, false, 0, w => w.Push(() => w.XrayPage(w.Data.Pick(0)!.Id)));
        yield return ("xhttp", true, true, 0, w =>
        {
            var sample = XrayImport.Parse(Preview.ExampleUri.Replace("type=ws", "type=xhttp")).Profiles.Single();
            w.Data.Add(sample);
            w.Push(() => w.XrayPage(sample.Id));
        }
        );
        yield return ("peers", false, true, 1, w => w.Push(() => w.WirePage(w.Data.Pick(1)!.Id)));
        yield return ("dns", true, false, 0, w => w.Push(() => w.NetworkPage(w.Data.Pick(0)!.Id)));
        yield return ("routes", true, false, 3, w => w.OpenRules());
        yield return ("rule", false, true, 3, w => w.EditRule(null, TrafficMode.Except, (_, _) => { }, 3, 3));
        yield return ("long-rules", false, true, 3, w =>
        {
            for (int i = 1; i <= 88; i++)
                w.Data.Rules.Items.Add(new()
                {
                    Kind = RuleKind.Domain,
                    Value = $"server{i}.example.net"
                });
            w.OpenRules();
        }
        );
        yield return ("tester", true, true, 3, w => w.TestRoute(w.Data.Rules, null));
        yield return ("review", false, true, 0, w => w.Push(() => w.ReviewProfiles(w.Data.Profiles.Where(p => p.Tab == 0).ToList())));
        yield return ("proposal", true, true, 0, w =>
        {
            var source = w.PreviewSubscription();
            w.Push(() => w.ReviewPolicy(source.Id));
        }
        );
        for (int i = 0; i < Sections.Length; i++)
        {
            int k = i;
            yield return ("section-" + k, true, i % 2 == 1, 3, w => w.OpenSettings(k));
            yield return ("compact-" + k, false, i % 2 == 0, 3, w => w.OpenSettings(k));
        }
    }
    // Only --snapshots builds these example subscriptions and sample latencies.
    // The interactive demo deliberately never pretends that a network check ran.
    internal void PreviewServers(string selected, bool table = false)
    {
        if (!demo || !Previewing) throw new InvalidOperationException();
        Pref.TableLayout = table;
        var north = new Subscription { Name = "Север", Url = "https://north.example.org/demo",
            Favorite = true, UsedBytes = 73443940762, TotalBytes = 214748364800, Expires = DateTimeOffset.UtcNow.AddDays(40) };
        var other = new Subscription { Name = "Европа", Url = "https://west.example.org/demo" };
        Data.Subscriptions.AddRange([north, other]);
        foreach (var (code, city, ms) in new[] { ("FI","Хельсинки",24), ("DE","Франкфурт",38), ("NL","Амстердам",45),
            ("SE","Стокгольм",52), ("PL","Варшава",79), ("FR","Париж",58), ("AT","Вена",47), ("CH","Цюрих",61) })
        {
            var p = XrayImport.Parse(Preview.ExampleUri.Replace("sample.example.org", code.ToLowerInvariant() + ".example.org")).Profiles.Single();
            p.Region = code;
            p.Name = city;
            p.SubscriptionId = code is "AT" or "CH" ? other.Id : north.Id;
            Data.Profiles.Add(p);
            if (code == selected) Data.Selected[0] = p.Id;
            measurements[(p.Id, true)] = (ProbeRevision(p), Environment.TickCount64,
                new ProbeResult(ms + " мс", "Пример для снимка экрана", true));
        }
        Go(0);
    }

    internal void PreviewActiveTable()
    {
        PreviewServers("DE", table: true);
        var mock = CurrentProfile(0)!;
        body.Child = Frame(ProfileList(0), ConnectionDisplay(0, mock,
            new SessionStatus(ConnectionStage.Running, "Адаптер активен", ProfileId: mock.Id, Since: DateTimeOffset.UtcNow)));
        counters!.Text = "00:12:07";
        receiveRate!.Text = "12,4 МБ/с";
        sendRate!.Text = "765,2 КБ/с";
    }

    internal Subscription PreviewSubscription()
    {
        var source = new Subscription { Name = "Пример", Url = "https://feed.example.org/demo" };
        Subscriptions.Merge(Data, source, ExampleFeed());
        return source;
    }
    private static ImportResult ExampleFeed()
    {
        var result = XrayImport.Parse("trojan://synthetic@vpn.example.org:443?security=tls&type=grpc#example");
        result.Proposals.Add(new PolicyProposal
        {
            Dns = ["9.9.9.9"],
            Items = [
            new(){Kind=RuleKind.Network,Value="203.0.113.0/24",Action=PathChoice.Block},
            new(){Kind=RuleKind.DomainTree,Value="office.example.net",Action=PathChoice.Direct}
        ]
        });
        return result;
    }
}
