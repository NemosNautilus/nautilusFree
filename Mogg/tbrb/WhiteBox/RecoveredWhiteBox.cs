using TbrbCrypto.Container;
using TbrbCrypto.Primitives;
using System;

namespace TbrbCrypto.WhiteBox;

/// <summary>
/// A white-box instance with its AES key and byte encodings recovered. It produces the same
/// keystream as the tables using standard AES, and can regenerate the tables for another key.
/// </summary>
internal sealed class RecoveredWhiteBox
{
    readonly WhiteBoxTables tables;
    readonly Aes128 aes;
    readonly byte[][] roundKeys;

    // Per state byte: round-0 table input -> AES state byte before AddRoundKey.
    readonly byte[][] roundZeroDecoding = new byte[16][];
    // Per row: AES state byte -> encoded input of a middle-round table (the state encoding G).
    readonly byte[][] stateEncoding = new byte[4][];
    // Per state byte: encoded chunk-input byte -> AES input byte.
    readonly byte[][] externalInputDecoding = new byte[16][];
    // Per state byte: AES output byte -> external keystream byte.
    readonly byte[][] outputEncoding = new byte[16][];
    // AES input byte 15 -> its value in the next block. Only byte 15 advances, with no carry.
    readonly byte[] counterTransition = new byte[256];

    public byte[] Key { get; }

    RecoveredWhiteBox(WhiteBoxTables tables)
    {
        this.tables = tables;
        RecoveredKey recovered = KeyRecovery.Recover(tables);
        Key = recovered.Key;
        aes = new Aes128(Key);
        roundKeys = Aes128.ExpandKey(Key);
        byte[][] rowDecoders = recovered.RowDecoders;

        // Step 4: G^-1(x) = S^-1(P_row^-1(L[2,j](x))) ^ K[2,src(j)]
        for (int row = 0; row < 4; row++)
        {
            byte keyByte = roundKeys[2][Aes128.ShiftRowsSource(row)];
            stateEncoding[row] = Permutation.Invert(DecodeRoundInputs(rowDecoders[row], 2, row, keyByte));
        }

        // The same relation on rounds 0 and 9 yields the external input and output encodings.
        for (int slot = 0; slot < 16; slot++)
        {
            int source = Aes128.ShiftRowsSource(slot);
            int row = slot % 4;
            byte[] inputDecoding = DecodeRoundInputs(rowDecoders[row], 0, slot, roundKeys[0][source]);
            roundZeroDecoding[source] = inputDecoding;

            Span<byte> inputTable = tables.InputTable(source);
            Span<byte> finalRound = tables.RoundTable(9, slot);
            Span<byte> outputTable = tables.OutputTable(slot);
            byte finalXor = tables.FinalXor(slot);
            externalInputDecoding[source] = new byte[256];
            outputEncoding[slot] = new byte[256];
            for (int value = 0; value < 256; value++)
            {
                externalInputDecoding[source][value] = inputDecoding[inputTable[value]];

                // Run AES output byte `value` backwards to the round-9 input, then forwards through the tables.
                int roundNineInput = Aes128.InverseSBox[value ^ roundKeys[10][slot]] ^ roundKeys[9][source];
                byte encodedState = stateEncoding[row][roundNineInput];
                outputEncoding[slot][value] = outputTable[finalRound[encodedState] ^ finalXor];
            }
            Permutation.RequireValid(externalInputDecoding[source]);
            Permutation.RequireValid(outputEncoding[slot]);
        }

        // Step 5: decode the counter table through byte 15's round-zero encoding.
        byte[] lastDecoding = roundZeroDecoding[15];
        byte[] lastEncoding = Permutation.Invert(lastDecoding);
        Span<byte> counterTable = tables.CounterTable;
        for (int value = 0; value < 256; value++) counterTransition[value] = lastDecoding[counterTable[lastEncoding[value]]];
        Permutation.RequireValid(counterTransition);
    }

    public static RecoveredWhiteBox Recover(WhiteBoxTables tables) => new(tables);

    /// <summary>The 128 keystream bytes for one chunk head.</summary>
    /// <param name="encodedInput">The chunk's white-box input, from <see cref="ChunkObfuscation.ChunkInput"/>.</param>
    public byte[] HeadKeystream(ReadOnlySpan<byte> encodedInput)
    {
        if (encodedInput.Length != Aes128.BlockLength) throw new ArgumentException("AES blocks are 16 bytes", nameof(encodedInput));
        var block = new byte[16];
        var encrypted = new byte[16];
        var keystream = new byte[ChunkObfuscation.HeadLength];
        for (int i = 0; i < 16; i++) block[i] = externalInputDecoding[i][encodedInput[i]];
        for (int b = 0; b < ChunkObfuscation.BlocksPerHead; b++)
        {
            aes.EncryptBlock(block, encrypted);
            for (int i = 0; i < 16; i++) keystream[16 * b + i] = outputEncoding[i][encrypted[i]];
            block[15] = counterTransition[block[15]];
        }
        return keystream;
    }

    /// <summary>
    /// Builds tables for <paramref name="newKey"/> that keep every original byte encoding.
    /// </summary>
    /// <remarks>
    /// Key-bearing round tables become L_new(x) = L_old(E(D(x) ^ oldRoundKey ^ newRoundKey)), where D/E are
    /// that table's input decoding/encoding. Output tables are rebuilt around the new round-10 key.
    /// All other tables are unchanged.
    /// </remarks>
    public WhiteBoxTables Rekey(byte[] newKey)
    {
        byte[][] newRoundKeys = Aes128.ExpandKey(newKey);
        WhiteBoxTables rekeyed = tables.Clone();
        var stateDecoding = new byte[4][];
        for (int row = 0; row < 4; row++) stateDecoding[row] = Permutation.Invert(stateEncoding[row]);

        for (int slot = 0; slot < 16; slot++)
        {
            int source = Aes128.ShiftRowsSource(slot);
            int row = slot % 4;
            byte[] roundZeroEncoding = Permutation.Invert(roundZeroDecoding[source]);

            for (int round = 0; round < Aes128.Rounds; round++)
            {
                byte[] decoding = round == 0 ? roundZeroDecoding[source] : stateDecoding[row];
                byte[] encoding = round == 0 ? roundZeroEncoding : stateEncoding[row];
                int keyDifference = roundKeys[round][source] ^ newRoundKeys[round][source];
                Span<byte> original = tables.RoundTable(round, slot);
                Span<byte> target = rekeyed.RoundTable(round, slot);
                for (int value = 0; value < 256; value++) target[value] = original[encoding[decoding[value] ^ keyDifference]];
            }

            // Round 9's original table, as a map from S-box output to encoded table output.
            Span<byte> finalRound = tables.RoundTable(9, slot);
            var finalEncoding = new byte[256];
            for (int value = 0; value < 256; value++)
                finalEncoding[value] = finalRound[stateEncoding[row][Aes128.InverseSBox[value] ^ roundKeys[9][source]]];
            byte[] finalDecoding = Permutation.Invert(finalEncoding);

            byte finalXor = tables.FinalXor(slot);
            Span<byte> outputTable = rekeyed.OutputTable(slot);
            for (int value = 0; value < 256; value++)
                outputTable[value] = outputEncoding[slot][finalDecoding[value ^ finalXor] ^ newRoundKeys[10][slot]];
        }
        return rekeyed;
    }

    // Undoes L[round,slot](x) = P_row(S(decoding(x) ^ roundKey)), returning decoding.
    byte[] DecodeRoundInputs(byte[] rowDecoder, int round, int slot, byte keyByte)
    {
        Span<byte> roundTable = tables.RoundTable(round, slot);
        var decoding = new byte[256];
        for (int value = 0; value < 256; value++)
            decoding[value] = (byte)(Aes128.InverseSBox[rowDecoder[roundTable[value]]] ^ keyByte);
        return decoding;
    }
}
