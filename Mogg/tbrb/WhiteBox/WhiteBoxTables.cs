using System.Buffers.Binary;
using System;
using System.IO;

namespace TbrbCrypto.WhiteBox;

/// <summary>
/// The game's white-box AES tables, in the layout they occupy in memory once a key block is loaded.
/// </summary>
/// <remarks>
/// <code>
///   offset  table          shape               role
///   12      input          16 x 256            encoded chunk-input byte -> round-0 input, per state byte
///   4108    round          10 x 16 x 256       per round and output slot: encoded SubBytes(x ^ roundKey)
///   45068   mix-column     4 rows x 256 x 4    encoded MixColumns contributions, big-endian words
///   49164   final XOR      16 x 256            only the first byte of each table is used
///   53260   output         16 x 256            last-round output -> external keystream byte
///   57356   counter        256                 advances encoded state byte 15 between blocks
/// </code>
/// A "slot" is an output position of a round; round tables for slot s read state byte
/// <c>Aes128.ShiftRowsSource(s)</c>. See docs/algorithm.md for the encodings involved.
/// </remarks>
internal sealed class WhiteBoxTables
{
    public const int MemoryLength = 63664;
    public const int KeyBlockLength = 63592;

    const int InputOffset = 12;
    const int RoundOffset = 4108;
    const int MixColumnOffset = 45068;
    const int FinalXorOffset = 49164;
    const int OutputOffset = 53260;
    const int CounterOffset = 57356;

    // Key-block byte ranges [Start, End), copied back to back into memory from InputOffset.
    // Checksummed segments are followed by the big-endian 32-bit sum of their bytes.
    static readonly (int Start, int End, bool Checksummed)[] KeyBlockSegments =
    {
        (64, 4160, true),
        (4164, 45124, true),
        (45128, 49224, true),
        (49228, 53324, true),
        (53328, 57424, true),
        (57428, 59476, true),
        (59480, 59488, false),
        (59492, 63588, false),
    };

    public byte[] Memory { get; }

    public WhiteBoxTables(byte[] memory)
    {
        if (memory == null)
            throw new ArgumentNullException(nameof(memory));
        if (memory.Length != MemoryLength) throw new ArgumentException("invalid white-box table size", nameof(memory));
        Memory = memory;
    }

    public Span<byte> InputTable(int stateIndex) => Memory.AsSpan(InputOffset + 256 * stateIndex, 256);
    public Span<byte> RoundTable(int round, int slot) => Memory.AsSpan(RoundOffset + 4096 * round + 256 * slot, 256);
    public Span<byte> MixColumnEntry(int row, int value) => Memory.AsSpan(MixColumnOffset + 4 * (256 * row + value), 4);
    public ref byte FinalXor(int slot) => ref Memory[FinalXorOffset + 256 * slot];
    public Span<byte> OutputTable(int slot) => Memory.AsSpan(OutputOffset + 256 * slot, 256);
    public Span<byte> CounterTable => Memory.AsSpan(CounterOffset, 256);

    public WhiteBoxTables Clone() => new((byte[])Memory.Clone());

    public static WhiteBoxTables FromKeyBlock(ReadOnlySpan<byte> keyBlock)
    {
        if (keyBlock.Length != KeyBlockLength) throw new InvalidDataException($"unexpected key block size {keyBlock.Length}");
        var memory = new byte[MemoryLength];
        int destination = InputOffset;
        for (int i = 0; i < KeyBlockSegments.Length; i++)
        {
            var (start, end, checksummed) = KeyBlockSegments[i];
            ReadOnlySpan<byte> segment = keyBlock.Slice(start, end - start);
            if (checksummed && ByteSum(segment) != BinaryPrimitives.ReadUInt32BigEndian(keyBlock.Slice(end)))
                throw new InvalidDataException($"key block checksum mismatch in segment {i}");
            segment.CopyTo(memory.AsSpan(destination));
            destination += segment.Length;
        }
        return new WhiteBoxTables(memory);
    }

    /// <summary>
    /// Serializes the tables into a copy of <paramref name="template"/>, keeping its generator header
    /// and the bytes between segments, and regenerating the segment checksums.
    /// </summary>
    public byte[] ToKeyBlock(ReadOnlySpan<byte> template)
    {
        if (template.Length != KeyBlockLength) throw new ArgumentException("invalid key block template", nameof(template));
        byte[] keyBlock = template.ToArray();
        int source = InputOffset;
        foreach (var (start, end, checksummed) in KeyBlockSegments)
        {
            Span<byte> segment = keyBlock.AsSpan(start, end - start);
            Memory.AsSpan(source, segment.Length).CopyTo(segment);
            source += segment.Length;
            if (checksummed) BinaryPrimitives.WriteUInt32BigEndian(keyBlock.AsSpan(end), ByteSum(segment));
        }
        return keyBlock;
    }

    static uint ByteSum(ReadOnlySpan<byte> data)
    {
        uint sum = 0;
        foreach (byte value in data) sum += value;
        return sum;
    }
}
