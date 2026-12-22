using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using LocalDPI.Core.Dns;

namespace LocalDPI.App.Engine;

/// <summary>DoH 上游（RFC 8484 POST，application/dns-message，直连 IP 或域名）。</summary>
public sealed class DohTransport : IDnsTransport
{
    private readonly HttpClient _http;
    private readonly Uri _uri;

    public string Description { get; }

    public DohTransport(string url)
    {
        _uri = new Uri(url);
        Description = "doh:" + _uri.Host;
        _http = new HttpClient
        {
            Timeout = Timeout.InfiniteTimeSpan, // 超时由调用方 CancellationToken 控制
        };
    }

    public async Task<byte[]> QueryAsync(byte[] query, TimeSpan timeout, CancellationToken cancellationToken)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        cts.CancelAfter(timeout);

        using var content = new ByteArrayContent(query);
        content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/dns-message");
        using var request = new HttpRequestMessage(HttpMethod.Post, _uri) { Content = content };
        request.Headers.Accept.Add(new System.Net.Http.Headers.MediaTypeWithQualityHeaderValue("application/dns-message"));

        using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseContentRead, cts.Token);
        response.EnsureSuccessStatusCode();
        byte[] body = await response.Content.ReadAsByteArrayAsync(cts.Token);
        if (body.Length < DnsMessage.MinHeaderLength)
        {
            throw new InvalidDataException("DoH 响应过短");
        }

        return body;
    }
}

/// <summary>普通 UDP DNS 上游（每次查询独立短连接 socket，天然支持并发）。</summary>
public sealed class UdpDnsTransport : IDnsTransport
{
    private readonly IPAddress _address;
    private readonly int _port;

    public string Description { get; }

    public UdpDnsTransport(string normalized)
    {
        // 规范形式：host:port 或 [v6]:port（由 DnsUpstream.TryNormalize 产出）
        string host = normalized;
        _port = 53;
        if (normalized.StartsWith('['))
        {
            int close = normalized.IndexOf(']');
            host = normalized[1..close];
            if (close + 1 < normalized.Length && normalized[close + 1] == ':')
            {
                _port = int.Parse(normalized[(close + 2)..]);
            }
        }
        else
        {
            int colon = normalized.LastIndexOf(':');
            if (colon > 0)
            {
                host = normalized[..colon];
                _port = int.Parse(normalized[(colon + 1)..]);
            }
        }

        _address = IPAddress.Parse(host);
        Description = $"udp:{host}:{_port}";
    }

    public async Task<byte[]> QueryAsync(byte[] query, TimeSpan timeout, CancellationToken cancellationToken)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        cts.CancelAfter(timeout);

        using var client = new UdpClient(_address.AddressFamily);
        client.Connect(_address, _port);
        await client.SendAsync(query, query.Length, cts.Token);
        UdpReceiveResult result = await client.ReceiveAsync(cts.Token);
        if (result.Buffer.Length < DnsMessage.MinHeaderLength)
        {
            throw new InvalidDataException("UDP 响应过短");
        }

        return result.Buffer;
    }
}

/// <summary>按规范化配置创建 transport。</summary>
public static class DnsTransportFactory
{
    public static IDnsTransport Create(string normalized, bool isDoh) =>
        isDoh ? new DohTransport(normalized) : new UdpDnsTransport(normalized);
}
