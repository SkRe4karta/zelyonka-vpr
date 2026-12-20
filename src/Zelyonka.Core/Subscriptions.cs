using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;

namespace Zelyonka.Core;

public sealed record UpdateStats(int Added, int Updated, int Archived, int Warnings);

public static class Subscriptions
{
    public static Uri CheckUrl(string url)
    {
        if (url.Length>8192 || !Uri.TryCreate(url.Trim(),UriKind.Absolute,out var uri) ||
            uri.Scheme!="https" || uri.UserInfo.Length!=0 || uri.Fragment.Length!=0 || uri.IsLoopback ||
            uri.HostNameType is not (UriHostNameType.Dns or UriHostNameType.IPv4 or UriHostNameType.IPv6))
            throw new ClientException("Нужен адрес HTTPS без логина, пароля и фрагмента.");
        var host=Validate.Host(uri.IdnHost);
        if(IPAddress.TryParse(host,out var ip) && !Networks.IsPublic(ip) || !host.Contains('.') && !host.Contains(':') ||
            host.EndsWith(".local") || host.EndsWith(".localhost"))
            throw new ClientException("Для подписки нужен внешний адрес HTTPS.");
        return uri;
    }

    private static async ValueTask<Stream> ConnectPublic(SocketsHttpConnectionContext context,CancellationToken cancel)
    {
        var ep=context.DnsEndPoint;
        var addresses = await Dns.GetHostAddressesAsync(ep.Host, cancel);
        if (addresses.Length==0 || !addresses.All(Networks.IsPublic)) throw new ClientException("Источник использует локальный или служебный адрес.");
        foreach (var ip in addresses)
        {
            var sock=new Socket(ip.AddressFamily,SocketType.Stream,ProtocolType.Tcp);
            try
            {
                await sock.ConnectAsync(new IPEndPoint(ip,ep.Port),cancel);
                return new NetworkStream(sock,ownsSocket:true);
            }
            catch(SocketException) { sock.Dispose(); }
            catch { sock.Dispose(); throw; }
        }
        throw new ClientException("Сервер подписки не отвечает.");
    }

    public static async Task<ImportResult> FetchAsync(Subscription source,int timeoutSeconds,CancellationToken cancel)
    {
        using var timeout=CancellationTokenSource.CreateLinkedTokenSource(cancel);
        timeout.CancelAfter(TimeSpan.FromSeconds(Math.Clamp(timeoutSeconds,5,90)));
        using var handler=new SocketsHttpHandler{
            AllowAutoRedirect=false,UseProxy=false,UseCookies=false,ConnectCallback=ConnectPublic,
            AutomaticDecompression=DecompressionMethods.GZip|DecompressionMethods.Deflate|DecompressionMethods.Brotli,
            MaxResponseHeadersLength=64
        };
        using var client=new HttpClient(handler);
        if (!client.DefaultRequestHeaders.UserAgent.TryParseAdd(Validate.Text(source.UserAgent,"User-Agent")))
            throw new ClientException("Проверьте User-Agent.");
        var url=CheckUrl(source.Url);
        for(int i=0;i<4;i++)
        {
            using var response=await client.GetAsync(url,HttpCompletionOption.ResponseHeadersRead,timeout.Token);
            if ((int)response.StatusCode is >=300 and <=399 && response.Headers.Location != null)
            {
                var next=CheckUrl(new Uri(url,response.Headers.Location).AbsoluteUri);
                if(next.IdnHost!=url.IdnHost || next.Port!=url.Port)
                    throw new ClientException("Источник перенаправляет на другой сервер. Проверьте адрес у провайдера.");
                url=next;continue;
            }
            if (response.StatusCode is HttpStatusCode.Forbidden or HttpStatusCode.Unauthorized or HttpStatusCode.Gone)
                throw new ClientException("Провайдер отклонил запрос. Проверьте доступ и лимит устройств.");
            if (!response.IsSuccessStatusCode) throw new ClientException($"Ошибка подписки HTTP {(int)response.StatusCode}.");
            if (response.Content.Headers.ContentLength > XrayImport.Limit)
                throw new ClientException("Размер ответа больше 2 МБ.");
            await using var stream=await response.Content.ReadAsStreamAsync(timeout.Token);
            var buffer=new byte[XrayImport.Limit+1];
            int read=await stream.ReadAtLeastAsync(buffer,buffer.Length,throwOnEndOfStream:false,timeout.Token);
            if(read>XrayImport.Limit) throw new ClientException("Превышен допустимый размер подписки.");
            var result=XrayImport.Parse(Encoding.UTF8.GetString(buffer,0,read));
            if(response.Headers.TryGetValues("subscription-userinfo",out var values))
                ParseInfo(source,string.Join(";",values));
            if (response.Headers.TryGetValues("profile-update-interval",out var hours) && source.LastSuccess==null &&
                int.TryParse(hours.FirstOrDefault(),out var h)) source.RefreshHours=Math.Clamp(h,1,168);
            return result;
        }
        throw new ClientException("Слишком много перенаправлений.");
    }

    public static void ParseInfo(Subscription source,string info)
    {
        Dictionary<string,long> values=new(StringComparer.OrdinalIgnoreCase);
        foreach(var part in info.Split(';'))
        {
            var kv=part.Split('=',2,StringSplitOptions.TrimEntries);
            if(kv.Length==2 && long.TryParse(kv[1],out var number) && number>=0) values[kv[0]]=number;
        }
        long u=values.GetValueOrDefault("upload"),d=values.GetValueOrDefault("download");
        source.UsedBytes=(values.ContainsKey("upload") || values.ContainsKey("download")) && u<=long.MaxValue-d?u+d:null;
        source.TotalBytes=values.TryGetValue("total",out var total) && total>0?total:null;
        source.Expires=values.TryGetValue("expire",out var end) && end is >0 and <=253402300799?DateTimeOffset.FromUnixTimeSeconds(end):null;
    }

    public static UpdateStats Merge(ClientState model, Subscription sub, ImportResult input, bool allowReplaceMissing=true)
    {
        var nodes=input.Profiles.Where(p=>p.Name.Contains(sub.Filter,StringComparison.OrdinalIgnoreCase)).ToList();
        if (nodes.Count==0) throw new ClientException("После фильтрации не осталось узлов. Прежняя версия сохранена.");
        var previous=model.Profiles.Where(p=>p.SubscriptionId==sub.Id).ToList();
        var remaining=new HashSet<Guid>(previous.Select(p=>p.Id));
        int added=0, updated=0, archived=0;
        foreach (var incoming in nodes)
        {
            var match=previous.FirstOrDefault(x=>remaining.Contains(x.Id) && x.Payload==incoming.Payload)
                ?? previous.FirstOrDefault(x=>remaining.Contains(x.Id) && x.SourceId==incoming.SourceId);
            if(match!=null)
            {
                remaining.Remove(match.Id);
                if (match.Payload!=incoming.Payload || match.Name!=incoming.Name || match.Archived) updated++;
                match.Payload=incoming.Payload;
                match.SourceId=incoming.SourceId;
                match.Name=incoming.Name;
                match.Host=incoming.Host;match.Port=incoming.Port;
                match.Archived=false;
            }
            else
            {
                incoming.SubscriptionId=sub.Id;
                model.Settings.InitializeNew(incoming);
                model.Profiles.Add(incoming);added++;
            }
        }
        if(allowReplaceMissing && !input.Warnings.Any(x=>x.StartsWith("Узел ")))
            foreach(var item in previous.Where(x=>remaining.Contains(x.Id) && !x.Archived))
            {
                item.Archived=true; archived++;
            }
        string? pending=input.Proposals.Count!=0?JsonSerializer.Serialize(input.Proposals):null;
        sub.PendingPolicy=pending!=null && XrayImport.Digest(pending)!=sub.ReviewedDigest?pending:null;
        sub.LastSuccess=DateTimeOffset.UtcNow;
        int i=model.Subscriptions.FindIndex(x=>x.Id==sub.Id);
        if(i>=0)model.Subscriptions[i]=sub;else model.Subscriptions.Add(sub);
        if (!model.Selected.TryGetValue(0,out var selected) || !model.Profiles.Any(x=>x.Id==selected&&!x.Archived))
            model.Selected[0]=model.Profiles.First(p=>!p.Archived && p.Tab==0).Id;
        return new(added,updated,archived,input.Warnings.Count);
    }

    public static void Review(ClientState state,Subscription source,PolicyProposal? choice,bool dns,bool routes)
    {
        if(source.PendingPolicy==null) return;
        if(choice!=null)
        {
            foreach(var profile in state.Profiles.Where(x=>x.SubscriptionId==source.Id&&!x.Archived))
            {
                if(dns && choice.Dns.Length!=0) profile.Dns=string.Join(", ",choice.Dns);
                if(routes && choice.Items.Count!=0)
                {
                    profile.CustomRules ??= state.Copy(state.Rules);
                    foreach(var proposed in choice.Items)
                    {
                        proposed.Normalize();
                        if(profile.CustomRules.Items.Any(x=>x.Kind==proposed.Kind && x.Value==proposed.Value &&
                            x.Transport==proposed.Transport && x.PortRange==proposed.PortRange)) continue;
                        var copy=state.Copy(proposed);
                        copy.Id=Guid.NewGuid();
                        if(copy.Action==PathChoice.Direct && profile.CustomRules.Mode==TrafficMode.All)
                            profile.CustomRules.Mode=TrafficMode.Except;
                        profile.CustomRules.Items.Add(copy);
                    }
                }
            }
        }
        source.ReviewedDigest=XrayImport.Digest(source.PendingPolicy);
        source.PendingPolicy=null;
    }
}
