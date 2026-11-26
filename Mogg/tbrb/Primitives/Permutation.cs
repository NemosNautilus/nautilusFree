using System;
using System.IO;

namespace TbrbCrypto.Primitives;

/// <summary>Helpers for byte permutations stored as 256-entry lookup tables.</summary>
internal static class Permutation
{
    public const int Size = 256;

    public static byte[] Identity()
    {
        var table = new byte[Size];
        for (int i = 0; i < Size; i++) table[i] = (byte)i;
        return table;
    }

    /// <summary>Inverts a lookup table, rejecting tables that are not bijective.</summary>
    public static byte[] Invert(ReadOnlySpan<byte> table)
    {
        if (table.Length != Size) throw new ArgumentException("permutation tables have 256 entries", nameof(table));
        var inverse = new byte[Size];
        Span<bool> seen = stackalloc bool[Size];
        for (int i = 0; i < Size; i++)
        {
            if (seen[table[i]]) throw new InvalidDataException("white-box encoding is not a byte permutation");
            seen[table[i]] = true;
            inverse[table[i]] = (byte)i;
        }
        return inverse;
    }

    public static void RequireValid(ReadOnlySpan<byte> table) => Invert(table);
}
