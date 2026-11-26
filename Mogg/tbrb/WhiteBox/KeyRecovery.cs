using TbrbCrypto.Primitives;
using System;
using System.Collections.Generic;
using System.IO;

namespace TbrbCrypto.WhiteBox;

/// <summary>The recovered AES key and, per row, the decoder that strips P_row from round outputs.</summary>
internal sealed record RecoveredKey(byte[] Key, byte[][] RowDecoders);

/// <summary>
/// Extracts the AES-128 key from TBRB's white-box tables. Step numbers and notation
/// (G, B, P_row, L, T) follow docs/algorithm.md.
/// </summary>
internal static class KeyRecovery
{
    // MixColumns coefficients from each input row to output position 0.
    static readonly byte[] MixColumnCoefficients = { 2, 3, 1, 1 };

    readonly record struct AffineOffsets(byte Input, byte Output);

    public static RecoveredKey Recover(WhiteBoxTables tables)
    {
        // Step 1: T[row,0] o L[2,row] cancels P_row, leaving an affine-wrapped S-box per row.
        var composed = new byte[4][];
        for (int row = 0; row < 4; row++)
        {
            composed[row] = new byte[256];
            Span<byte> roundTable = tables.RoundTable(2, row);
            for (int x = 0; x < 256; x++) composed[row][x] = tables.MixColumnEntry(row, roundTable[x])[0];
        }

        var normalized = new byte[256];
        for (int x = 0; x < 256; x++) normalized[x] = (byte)(composed[0][x] ^ composed[0][0]);

        // Each candidate is B, the inverse linear part of G; all four rows must agree on it.
        foreach (byte[] stateLinearInverse in FindOutputLinearMaps(normalized))
        {
            byte[] stateLinear = Permutation.Invert(stateLinearInverse);
            var matches = new AffineOffsets[4];
            bool allRowsMatch = true;
            for (int row = 0; row < 4 && allRowsMatch; row++)
            {
                AffineOffsets? match = MatchWithOutputMap(composed[row], stateLinearInverse, stateLinear, MixColumnCoefficients[row]);
                allRowsMatch = match.HasValue;
                if (match.HasValue) matches[row] = match.Value;
            }
            if (!allRowsMatch) continue;

            // Step 2: the XOR of the output offsets is G(0).
            int g0 = 0;
            foreach (AffineOffsets match in matches) g0 ^= match.Output;
            byte[][] rowDecoders = RecoverRowDecoders(tables, stateLinearInverse, matches);
            byte stateInputOffset = stateLinearInverse[g0];

            // Step 3: read round 2's key, invert the schedule, and confirm against round 3.
            byte[]? secondRoundKey = RecoverRoundKey(tables, 2, rowDecoders, stateInputOffset);
            if (secondRoundKey is null) continue;
            byte[] key = Aes128.ReverseKeySchedule(secondRoundKey, 2);
            byte[]? thirdRoundKey = RecoverRoundKey(tables, 3, rowDecoders, stateInputOffset);
            if (thirdRoundKey is not null && thirdRoundKey.AsSpan().SequenceEqual(Aes128.ExpandKey(key)[3]))
                return new RecoveredKey(key, rowDecoders);
        }
        throw new InvalidDataException("could not recover the AES key from the white-box tables");
    }

    /// <summary>
    /// Yields candidate linear maps B with <c>B(table(x)) == 2 * (S(A(x) ^ o) ^ S(o))</c>, over all offsets o.
    /// </summary>
    /// <remarks>
    /// With H = 2 * (the S-box's linear part), S_o(o * x) = H(o^-1 * H^-1(S_1(x))), so only offsets
    /// 0 and 1 need a search; the solutions for offsets 2..255 follow algebraically from offset 1.
    /// </remarks>
    static IEnumerable<byte[]> FindOutputLinearMaps(byte[] normalizedTable)
    {
        var h = new byte[256];
        for (int x = 0; x < 256; x++) h[x] = Gf256.Multiply(2, Aes128.SBox[Gf256.Inverse((byte)x)] ^ Aes128.SBox[0]);
        byte[] hInverse = Permutation.Invert(h);

        for (int representative = 0; representative < 2; representative++)
        {
            var normalizedSBox = new byte[256];
            for (int x = 0; x < 256; x++)
                normalizedSBox[x] = Gf256.Multiply(2, Aes128.SBox[x ^ representative] ^ Aes128.SBox[representative]);

            foreach (byte[] outputMap in LinearEquivalence.FindOutputMaps(normalizedSBox, normalizedTable))
            {
                if (representative == 0)
                {
                    yield return outputMap;
                    continue;
                }
                for (int offset = 1; offset < 256; offset++)
                {
                    byte inverseOffset = Gf256.Inverse((byte)offset);
                    var derived = new byte[256];
                    for (int x = 0; x < 256; x++) derived[x] = h[Gf256.Multiply(inverseOffset, hInverse[outputMap[x]])];
                    yield return derived;
                }
            }
        }
    }

    // P_row^-1(y) = M[row,0]^-1 * B(T[row,0](y) ^ e[row])
    static byte[][] RecoverRowDecoders(WhiteBoxTables tables, byte[] stateLinearInverse, AffineOffsets[] matches)
    {
        var rowDecoders = new byte[4][];
        for (int row = 0; row < 4; row++)
        {
            rowDecoders[row] = new byte[256];
            byte inverseCoefficient = Gf256.Inverse(MixColumnCoefficients[row]);
            for (int value = 0; value < 256; value++)
            {
                byte mixed = tables.MixColumnEntry(row, value)[0];
                rowDecoders[row][value] = Gf256.Multiply(inverseCoefficient, stateLinearInverse[mixed ^ matches[row].Output]);
            }
        }
        return rowDecoders;
    }

    // Each decoded round table is S(affine(x)); its input offset, corrected by B(G(0)), is the key byte.
    // This relies on TBRB reusing one affine state encoding for every byte of the middle rounds.
    static byte[]? RecoverRoundKey(WhiteBoxTables tables, int round, byte[][] rowDecoders, byte stateInputOffset)
    {
        var roundKey = new byte[16];
        var decoded = new byte[256];
        for (int slot = 0; slot < 16; slot++)
        {
            byte[] rowDecoder = rowDecoders[slot % 4];
            Span<byte> roundTable = tables.RoundTable(round, slot);
            for (int x = 0; x < 256; x++) decoded[x] = rowDecoder[roundTable[x]];
            AffineOffsets? match = MatchSBox(decoded);
            if (match is null) return null;
            roundKey[Aes128.ShiftRowsSource(slot)] = (byte)(match.Value.Input ^ stateInputOffset);
        }
        return roundKey;
    }

    // Finds offsets with B(table(x) ^ out) == coefficient * S(A(x) ^ in) for some linear A.
    static AffineOffsets? MatchWithOutputMap(byte[] table, byte[] stateLinearInverse, byte[] stateLinear, byte coefficient)
    {
        byte inverseCoefficient = Gf256.Inverse(coefficient);
        var inputMap = new byte[256];
        for (int offset = 0; offset < 256; offset++)
        {
            byte outputOffset = (byte)(table[0] ^ stateLinear[Gf256.Multiply(coefficient, Aes128.SBox[offset])]);
            int x;
            for (x = 1; x < 256; x++)
            {
                byte substituted = Gf256.Multiply(inverseCoefficient, stateLinearInverse[table[x] ^ outputOffset]);
                inputMap[x] = (byte)(Aes128.InverseSBox[substituted] ^ offset);
                if (!IsLinearSoFar(inputMap, x)) break;
            }
            if (x == 256) return new AffineOffsets((byte)offset, outputOffset);
        }
        return null;
    }

    // Finds offsets with table(x) ^ out == S(A(x) ^ in) for some linear A.
    static AffineOffsets? MatchSBox(byte[] table)
    {
        var inputMap = new byte[256];
        for (int offset = 0; offset < 256; offset++)
        {
            byte outputOffset = (byte)(table[0] ^ Aes128.SBox[offset]);
            int x;
            for (x = 1; x < 256; x++)
            {
                inputMap[x] = (byte)(Aes128.InverseSBox[table[x] ^ outputOffset] ^ offset);
                if (!IsLinearSoFar(inputMap, x)) break;
            }
            if (x == 256) return new AffineOffsets((byte)offset, outputOffset);
        }
        return null;
    }

    // Splits off the lowest set bit of input; both smaller parts have already been mapped.
    static bool IsLinearSoFar(byte[] map, int input)
    {
        int remainder = input & (input - 1);
        return remainder == 0 || map[input] == (map[remainder] ^ map[input ^ remainder]);
    }
}
