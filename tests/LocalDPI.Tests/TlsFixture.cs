namespace LocalDPI.Tests;

/// <summary>按 RFC 结构合成 TLS ClientHello 字节（与被测解析器独立实现）。</summary>
internal static class TlsFixture
{
    /// <summary>构造完整 TLS record（handshake ClientHello），sni 为 null 表示不带 SNI 扩展。</summary>
    public static byte[] ClientHello(string? sni)
    {
        using var body = new MemoryStream();

        // legacy_version
        body.WriteByte(0x03);
        body.WriteByte(0x03);

        // random（确定性 0..31）
        for (int i = 0; i < 32; i++)
        {
            body.WriteByte((byte)i);
        }

        // session_id（空）
        body.WriteByte(0x00);

        // cipher_suites（2 个）
        body.WriteByte(0x00);
        body.WriteByte(0x04);
        body.WriteByte(0x13);
        body.WriteByte(0x01);
        body.WriteByte(0x13);
        body.WriteByte(0x02);

        // compression_methods（1 个：null）
        body.WriteByte(0x01);
        body.WriteByte(0x00);

        // extensions
        using var ext = new MemoryStream();
        if (sni != null)
        {
            var host = System.Text.Encoding.ASCII.GetBytes(sni);
            int sniExtLen = 2 + 1 + 2 + host.Length; // list_len + name_type + name_len + name
            WriteU16(ext, 0x0000); // server_name
            WriteU16(ext, (ushort)sniExtLen);
            WriteU16(ext, (ushort)(sniExtLen - 2)); // server_name_list length
            ext.WriteByte(0x00); // host_name
            WriteU16(ext, (ushort)host.Length);
            ext.Write(host, 0, host.Length);
        }

        // 加一个 padding 扩展，保证扩展区非空（无 SNI 时也合法）
        {
            var pad = new byte[4];
            WriteU16(ext, 0x0015); // padding
            WriteU16(ext, (ushort)pad.Length);
            ext.Write(pad, 0, pad.Length);
        }

        var extBytes = ext.ToArray();
        WriteU16(body, (ushort)extBytes.Length);
        body.Write(extBytes, 0, extBytes.Length);

        var bodyBytes = body.ToArray();

        using var hs = new MemoryStream();
        hs.WriteByte(0x01); // ClientHello
        hs.WriteByte((byte)(bodyBytes.Length >> 16));
        hs.WriteByte((byte)(bodyBytes.Length >> 8));
        hs.WriteByte((byte)bodyBytes.Length);
        hs.Write(bodyBytes, 0, bodyBytes.Length);
        var hsBytes = hs.ToArray();

        using var record = new MemoryStream();
        record.WriteByte(0x16); // handshake
        record.WriteByte(0x03);
        record.WriteByte(0x01);
        record.WriteByte((byte)(hsBytes.Length >> 8));
        record.WriteByte((byte)hsBytes.Length);
        record.Write(hsBytes, 0, hsBytes.Length);
        return record.ToArray();
    }

    private static void WriteU16(Stream s, ushort v)
    {
        s.WriteByte((byte)(v >> 8));
        s.WriteByte((byte)v);
    }
}
