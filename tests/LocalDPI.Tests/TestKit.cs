namespace LocalDPI.Tests;

internal sealed class AssertionException : Exception
{
    public AssertionException(string message) : base(message)
    {
    }
}

/// <summary>极简断言与测试登记（零外部依赖，便于任意环境直接 dotnet run）。</summary>
internal static class T
{
    public static void True(bool condition, string message)
    {
        if (!condition)
        {
            throw new AssertionException(message);
        }
    }

    public static void False(bool condition, string message) => True(!condition, message);

    public static void Eq<T>(T expected, T actual, string message)
    {
        if (!EqualityComparer<T>.Default.Equals(expected, actual))
        {
            throw new AssertionException(
                $"{message}：期望 [{Format(expected)}]，实际 [{Format(actual)}]");
        }
    }

    public static void BytesEq(ReadOnlySpan<byte> expected, ReadOnlySpan<byte> actual, string message)
    {
        if (expected.Length != actual.Length)
        {
            throw new AssertionException(
                $"{message}：长度期望 {expected.Length}，实际 {actual.Length}");
        }

        for (int i = 0; i < expected.Length; i++)
        {
            if (expected[i] != actual[i])
            {
                throw new AssertionException(
                    $"{message}：第 {i} 字节期望 0x{expected[i]:X2}，实际 0x{actual[i]:X2}");
            }
        }
    }

    public static void Throws<TException>(Action action, string message) where TException : Exception
    {
        try
        {
            action();
        }
        catch (TException)
        {
            return;
        }
        catch (Exception ex)
        {
            throw new AssertionException($"{message}：期望 {typeof(TException).Name}，实际 {ex.GetType().Name}");
        }

        throw new AssertionException($"{message}：期望抛出 {typeof(TException).Name}，但未抛出");
    }

    private static string Format<T>(T value) => value switch
    {
        null => "null",
        byte[] b => Convert.ToHexString(b),
        _ => value.ToString() ?? "null",
    };
}
