using System.IO;
using System.Net.Http;
using System.Text.Json;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using Zelyonka.Core;
using Zelyonka.Windows;

namespace Zelyonka.UiChecks;

internal static partial class Program
{
    private const string Marker = "fixture-secret-do-not-display";
    private const string Address = "https://feed.example.org/download?token=" + Marker;
    private const string ColonName = "VPN: 東京 · Москва";
    private static readonly string LongTitle = string.Concat(Enumerable.Repeat("京浜東北線Север서울", 10));
    private static readonly string LongSource = string.Concat(Enumerable.Repeat("ДальнийВосток東京", 5));

    private static IEnumerable<Scene> LabelCases()
    {
        static void Set(ClientState state, string source, bool table = false, bool privateNames = false)
        {
            var profile = state.Profiles.First(p => p.Engine == Engine.Xray);
            var feed = new Subscription { Name = source, Url = Address };
            if (source == Address)
            {
                feed.Policy = new PolicyProposal
                {
                    Title = "Провайдер · " + Address,
                    Items = [new RouteRule { Kind = RuleKind.DomainTree, Value = "example.org", Action = PathChoice.Direct }]
                };
                var label = Core.Subscriptions.DomainSources(feed).Single().Label;
                if (label.Contains(Marker) || !label.Contains("feed.example.org"))
                    throw new InvalidOperationException("The domain source label must identify the site without exposing a URL.");
            }
            profile.SubscriptionId = feed.Id;
            profile.Alias = privateNames ? "Ключ · " + Address : LongTitle;
            state.Settings.TableLayout = table;
            state.Selected[0] = profile.Id;
            state.Subscriptions.Add(feed);
        }

        yield return new("long-compact", 408, 536, 0, Theme.Light, Prepare: s => Set(s, LongSource));
        yield return new("long-table", 408, 536, 0, Theme.Dark, Prepare: s => Set(s, LongSource, table: true));
        yield return new("long-wide", 1120, 810, 0, Theme.Dark, Prepare: s => Set(s, LongSource));
        yield return new("source-colon", 700, 536, 0, Theme.Light, Prepare: s => Set(s, ColonName));
        yield return new("private-labels", 700, 536, 0, Theme.Dark,
            Prepare: s => Set(s, "Личный · " + Address, privateNames: true));
        yield return new("private-settings", 408, 536, 3, Theme.Light,
            MainWindow.Scenes().Single(c => c.Name == "compact-2").Show, Prepare: s => Set(s, Address));
        yield return new("private-input", 408, 536, 0, Theme.Dark, Empty: true, Demo: false,
            Prepare: s => s.Settings.MaskImports = true);
        yield return new("private-error", 408, 536, 0, Theme.Light, w =>
        {
            Exception[] failures = [new IOException(Marker), new UnauthorizedAccessException(Marker),
                new JsonException(Marker), new HttpRequestException(Address)];
            if (failures.Any(e => Feedback.Explain(e).Contains(Marker)))
                throw new InvalidOperationException("The exception message exposed its input.");
            w.Toast(Feedback.Explain(failures[^1]), true);
        });
    }

    private static void VerifyLabelCase(FrameworkElement root, string scene)
    {
        if (scene == "private-input")
        {
            // Set the disconnected editor value directly without focus, input events or the clipboard.
            var editor = ControlChecks.Elements(root).OfType<TextBox>().Single(b =>
                AutomationProperties.GetName(b) == "Данные первого подключения");
            editor.Text = Address;
            root.UpdateLayout();
            if (editor.Visibility != Visibility.Hidden || editor.IsUndoEnabled ||
                !ControlChecks.Elements(root).OfType<TextBlock>().Any(x => x.Text == "Скрыто"))
                throw new InvalidOperationException("The unfocused import must show a masked placeholder.");
        }
        if (scene.StartsWith("private-", StringComparison.Ordinal))
        {
            var views = ControlChecks.Elements(root).ToArray();
            if (views.Any(v => AutomationProperties.GetName(v).Contains(Marker) ||
                AutomationProperties.GetHelpText(v).Contains(Marker) || v.ToolTip is string tip && tip.Contains(Marker) ||
                v is TextBlock label && label.Text.Contains(Marker) || v is TextBox input && input.Text.Contains(Marker)))
                throw new InvalidOperationException("A label, tooltip or accessible description exposed a private URL.");
            if (scene is "private-settings" or "private-labels" &&
                !views.OfType<TextBlock>().Any(t => t.Text == "feed.example.org"))
                throw new InvalidOperationException("The private URL must be replaced with a useful site label.");
        }
        if (scene is not ("source-colon" or "long-compact" or "long-table" or "long-wide")) return;
        var labels = ControlChecks.Elements(root).OfType<TextBlock>().Select(t => t.Text).ToHashSet();
        if (!labels.Contains(LongTitle) || !labels.Contains(scene == "source-colon" ? ColonName : LongSource))
            throw new InvalidOperationException("A profile name or subscription label disappeared.");
    }
}
