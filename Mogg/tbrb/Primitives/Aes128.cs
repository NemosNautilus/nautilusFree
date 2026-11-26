using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Parameters;
using System;

namespace TbrbCrypto.Primitives;

/// <summary>
/// AES-128 block encryption (delegated to BouncyCastle), plus the S-box, key schedule and
/// state indexing that white-box recovery needs to reason about individual rounds.
/// </summary>
/// <remarks>The 16-byte state is column-major: index = 4 * column + row.</remarks>
internal sealed class Aes128
{
    public const int KeyLength = 16;
    public const int BlockLength = 16;
    public const int Rounds = 10;

    public static readonly byte[] SBox = BuildSBox();
    public static readonly byte[] InverseSBox = Permutation.Invert(SBox);

    static readonly byte[] RoundConstants = { 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36 };

    readonly AesEngine engine = new();

    public Aes128(byte[] key)
    {
        RequireKey(key, nameof(key));
        engine.Init(true, new KeyParameter(key));
    }

    public void EncryptBlock(byte[] input, byte[] output) => engine.ProcessBlock(input, 0, output, 0);

    public static void RequireKey(byte[]? key, string paramName)
    {
        if (key == null)
            throw new ArgumentNullException(paramName);
        if (key.Length != KeyLength) throw new ArgumentException("AES-128 keys are 16 bytes", paramName);
    }

    /// <summary>The state index that ShiftRows moves into <paramref name="index"/>.</summary>
    public static int ShiftRowsSource(int index)
    {
        int column = index / 4;
        int row = index % 4;
        return 4 * ((column + row) % 4) + row;
    }

    /// <summary>Returns the 11 round keys (16 bytes each) for <paramref name="key"/>.</summary>
    public static byte[][] ExpandKey(ReadOnlySpan<byte> key)
    {
        if (key.Length != KeyLength) throw new ArgumentException("AES-128 keys are 16 bytes", nameof(key));
        Span<byte> words = stackalloc byte[16 * (Rounds + 1)];
        Span<byte> temp = stackalloc byte[4];
        key.CopyTo(words);
        for (int i = 16; i < words.Length; i += 4)
        {
            words.Slice(i - 4, 4).CopyTo(temp);
            if (i % 16 == 0) RotateSubstituteAddConstant(temp, i / 16);
            for (int j = 0; j < 4; j++) words[i + j] = (byte)(words[i - 16 + j] ^ temp[j]);
        }

        var roundKeys = new byte[Rounds + 1][];
        for (int round = 0; round <= Rounds; round++) roundKeys[round] = words.Slice(16 * round, 16).ToArray();
        return roundKeys;
    }

    /// <summary>Runs the key schedule backwards from the key of <paramref name="round"/> to the cipher key.</summary>
    public static byte[] ReverseKeySchedule(ReadOnlySpan<byte> roundKey, int round)
    {
        if (roundKey.Length != KeyLength) throw new ArgumentException("AES-128 round keys are 16 bytes", nameof(roundKey));
        if (round < 0)
            throw new ArgumentOutOfRangeException(nameof(round));

        if (round > Rounds)
            throw new ArgumentOutOfRangeException(nameof(round));

        Span<byte> words = stackalloc byte[16 * (round + 1)];
        Span<byte> temp = stackalloc byte[4];
        roundKey.CopyTo(words.Slice(16 * round));
        // Forward: w[i] = w[i-4] ^ f(w[i-1]). Walking i downwards recovers w[i-4] from known words.
        for (int i = 16 * round + 12; i >= 16; i -= 4)
        {
            words.Slice(i - 4, 4).CopyTo(temp);
            if (i % 16 == 0) RotateSubstituteAddConstant(temp, i / 16);
            for (int j = 0; j < 4; j++) words[i - 16 + j] = (byte)(words[i + j] ^ temp[j]);
        }
        return words.Slice(0, 16).ToArray();
    }

    static void RotateSubstituteAddConstant(Span<byte> word, int round)
    {
        byte first = word[0];
        word[0] = (byte)(SBox[word[1]] ^ RoundConstants[round - 1]);
        word[1] = SBox[word[2]];
        word[2] = SBox[word[3]];
        word[3] = SBox[first];
    }

    static byte[] BuildSBox()
    {
        var sbox = new byte[256];
        for (int i = 0; i < 256; i++)
        {
            byte x = Gf256.Inverse((byte)i);
            sbox[i] = (byte)(x ^ RotateLeft(x, 1)
                  ^ RotateLeft(x, 2)
                  ^ RotateLeft(x, 3)
                  ^ RotateLeft(x, 4)
                  ^ 0x63);
        }
        return sbox;
    }

    private static byte RotateLeft(byte value, int count)
    {
        count &= 7;
        return (byte)((value << count) | (value >> (8 - count)));
    }
}
