using System.Text;
using LocalDPI.Core.Dns;

namespace LocalDPI.Tests;

/// <summary>DNS 测试公共构造器。</summary>
internal static class DnsFixture
{
    /// <summary>构造标准查询：RD=1、单 question。</summary>
    public static byte[] Query(string name, ushort qtype, ushort id = 0x1234)
    {
        var qname = EncodeName(name);
        var packet = new byte[12 + qname.Length + 4];
        packet[0] = (byte)(id >> 8);
        packet[1] = (byte)id;
        packet[2] = 0x01; // RD
        packet[3] = 0x00;
        packet[5] = 0x01; // QDCOUNT=1
        qname.CopyTo(packet.AsSpan(12));
        int o = 12 + qname.Length;
        packet[o] = (byte)(qtype >> 8);
        packet[o + 1] = (byte)qtype;
        packet[o + 2] = 0x00;
        packet[o + 3] = 0x01; // IN
        return packet;
    }

    /// <summary>构造上游风格响应（ID=0，模拟 DoH）。</summary>
    public static byte[] ResponseWithZeroId(string name, ushort qtype, params byte[][] ips)
    {
        var query = Query(name, qtype, id: 0);
        DnsMessage.TryParseQuery(query, out var info);
        var records = ips.Select(ip => new DnsRecord(qtype, ip, 60)).ToList();
        return DnsMessage.BuildResponse(query, info, records, 60);
    }

    public static byte[] Ipv4(params byte[] octets) => octets;

    public static byte[] Ipv6Last4(byte last) => new byte[]
    {
        0x26, 0x06, 0x47, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, last,
    };

    private static byte[] EncodeName(string name)
    {
        var parts = name.TrimEnd('.').Split('.');
        using var ms = new MemoryStream();
        foreach (var part in parts)
        {
            var bytes = Encoding.ASCII.GetBytes(part);
            ms.WriteByte((byte)bytes.Length);
            ms.Write(bytes);
        }

        ms.WriteByte(0);
        return ms.ToArray();
    }
}
