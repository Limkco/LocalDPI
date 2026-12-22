using LocalDPI.Core.Dns;

namespace LocalDPI.Tests;

/// <summary>DNS 报文解析与构造。</summary>
internal static class DnsMessageTests
{
    public static void Parse_Query_Ok()
    {
        var query = DnsFixture.Query("www.example.com", DnsMessage.TypeA, id: 0xBEEF);
        T.True(DnsMessage.TryParseQuery(query, out var info), "查询可解析");
        T.Eq((ushort)0xBEEF, info.Id, "事务 ID");
        T.Eq("www.example.com", info.Name, "域名");
        T.Eq(DnsMessage.TypeA, info.QType, "类型");
        T.Eq(query.Length, info.QuestionEnd, "question 结束偏移");
    }

    public static void Parse_Rejects_Response_And_Malformed()
    {
        var query = DnsFixture.Query("a.test", DnsMessage.TypeA);
        query[2] |= 0x80; // QR=1 变成响应
        T.False(DnsMessage.TryParseQuery(query, out _), "QR=1 拒绝");
        T.False(DnsMessage.TryParseQuery(new byte[] { 1, 2, 3 }, out _), "过短拒绝");
        T.False(DnsMessage.TryParseQuery(Array.Empty<byte>(), out _), "空拒绝");

        var noQuestion = DnsFixture.Query("a.test", DnsMessage.TypeA);
        noQuestion[5] = 0; // QDCOUNT=0
        T.False(DnsMessage.TryParseQuery(noQuestion, out _), "无 question 拒绝");
    }

    public static void BuildResponse_Roundtrip()
    {
        var query = DnsFixture.Query("mail.google.com", DnsMessage.TypeA, id: 0x7777);
        T.True(DnsMessage.TryParseQuery(query, out var info), "前置：查询可解析");

        var records = new List<DnsRecord>
        {
            new(DnsMessage.TypeA, DnsFixture.Ipv4(142, 250, 10, 1), 120),
        };
        var response = DnsMessage.BuildResponse(query, info, records, 300);

        T.Eq((byte)0x77, response[0], "ID 高字节回写");
        T.Eq((byte)0x77, response[1], "ID 低字节回写");
        T.True((response[2] & 0x80) != 0, "QR=1");
        T.True((response[2] & 0x01) != 0, "RD 拷贝");
        T.True((response[3] & 0x80) != 0, "RA=1");

        T.True(DnsMessage.TryParseAnswers(response, out var parsed), "响应可解析出答案");
        T.Eq(1, parsed.Count, "答案数");
        T.Eq(DnsMessage.TypeA, parsed[0].Type, "答案类型");
        T.BytesEq(DnsFixture.Ipv4(142, 250, 10, 1), parsed[0].Ip, "答案 IP");
        T.Eq(120u, parsed[0].Ttl, "记录自带 TTL");
    }

    public static void ParseAnswers_Extracts_A_And_Aaaa()
    {
        var query = DnsFixture.Query("dual.test", DnsMessage.TypeA, id: 1);
        T.True(DnsMessage.TryParseQuery(query, out var info), "前置");
        var response = DnsMessage.BuildResponse(query, info, new List<DnsRecord>
        {
            new(DnsMessage.TypeA, DnsFixture.Ipv4(1, 2, 3, 4), 60),
            new(DnsMessage.TypeAAAA, DnsFixture.Ipv6Last4(0x2A), 60),
        }, 60);

        T.True(DnsMessage.TryParseAnswers(response, out var parsed), "可解析");
        T.Eq(2, parsed.Count, "A+AAAA 两条");
        T.Eq(DnsMessage.TypeAAAA, parsed[1].Type, "第二条 AAAA");
        T.Eq(16, parsed[1].Ip.Length, "AAAA 长度 16");

        T.False(DnsMessage.TryParseAnswers(query, out _), "查询不是响应");
        T.False(DnsMessage.TryParseAnswers(new byte[] { 0 }, out _), "畸形拒绝");
    }

    public static void WithId_Rewrites_Transaction_Id()
    {
        var response = DnsFixture.ResponseWithZeroId("x.test", DnsMessage.TypeA, DnsFixture.Ipv4(9, 9, 9, 9));
        T.Eq((byte)0, response[0], "前置：ID 为 0");

        var rewritten = DnsMessage.WithId(response, 0xABCD);
        T.Eq((byte)0xAB, rewritten[0], "新 ID 高字节");
        T.Eq((byte)0xCD, rewritten[1], "新 ID 低字节");
        T.Eq((byte)0, response[0], "原数组不被修改");
    }

    public static void IsCommonType_Filters()
    {
        T.True(DnsMessage.IsCommonType(DnsMessage.TypeA), "A 常见");
        T.True(DnsMessage.IsCommonType(DnsMessage.TypeAAAA), "AAAA 常见");
        T.False(DnsMessage.IsCommonType(16), "TXT 非常见");
        T.False(DnsMessage.IsCommonType(5), "CNAME 非常见");
    }
}
