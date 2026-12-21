using System.Runtime.InteropServices;

namespace LocalDPI.App.Native;

/// <summary>
/// WinDivert 2.2.2 P/Invoke 绑定。
/// WINDIVERT_ADDRESS 布局（80 字节，来自官方 include/windivert.h，MSVC 位域打包）：
///   0  int64  Timestamp
///   8  uint32 Layer:8 | Event:8 | Sniffed:1 | Outbound:1 | Loopback:1 | Impostor:1 |
///               IPv6:1 | IPChecksum:1 | TCPChecksum:1 | UDPChecksum:1 | Reserved:8
///   12 uint32 Reserved
///   16 union (64 字节，网络层为 IfIdx/SubIfIdx)
/// </summary>
internal static class WinDivertNative
{
    internal const int LayerNetwork = 0;
    internal const ulong FlagDrop = 0x0002;
    internal const int ParamQueueLength = 0;
    internal const int ParamQueueTime = 1;
    internal const int ShutdownBoth = 0x3;

    private const string Dll = "WinDivert.dll";

    [StructLayout(LayoutKind.Explicit, Size = 80)]
    internal struct WinDivertAddress
    {
        [FieldOffset(0)] public long Timestamp;
        [FieldOffset(8)] public uint Bits;
        [FieldOffset(12)] public uint Reserved;
        [FieldOffset(16)] public uint IfIdx;
        [FieldOffset(20)] public uint SubIfIdx;

        /// <summary>出站方向（Bits 第 17 位）。</summary>
        public readonly bool Outbound => (Bits & (1u << 17)) != 0;

        /// <summary>IPv6（Bits 第 20 位）。</summary>
        public readonly bool IsIpv6 => (Bits & (1u << 20)) != 0;
    }

    [DllImport(Dll, SetLastError = true, CharSet = CharSet.Ansi, ExactSpelling = true)]
    internal static extern IntPtr WinDivertOpen(
        string filter,
        int layer,
        short priority,
        ulong flags);

    [DllImport(Dll, SetLastError = true, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool WinDivertRecv(
        IntPtr handle,
        byte[] packet,
        uint packetLength,
        out uint recvLength,
        ref WinDivertAddress address);

    [DllImport(Dll, SetLastError = true, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool WinDivertSend(
        IntPtr handle,
        byte[] packet,
        uint packetLength,
        out uint sendLength,
        ref WinDivertAddress address);

    [DllImport(Dll, SetLastError = true, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool WinDivertShutdown(IntPtr handle, int how);

    [DllImport(Dll, SetLastError = true, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool WinDivertClose(IntPtr handle);

    [DllImport(Dll, SetLastError = true, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool WinDivertSetParam(IntPtr handle, int param, ulong value);
}
