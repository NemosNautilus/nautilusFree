using System.Buffers.Binary;
using TbrbCrypto.WhiteBox;
using System;
using System.IO;

namespace TbrbCrypto.Container;

/// <summary>Byte positions inside a version-16 MOGG, validated against the file length.</summary>
/// <remarks>
/// <code>
///   0      u32 LE  version (16)
///   4      u32 LE  audio offset
///   8      u32 LE  Ogg map version
///   12     u32 LE  Ogg buffer size
///   16     u32 LE  Ogg map entry count n
///   20     n x 8   Ogg map entries: (u32 byte offset into the audio, u32 sample position)
///   H      12      nonce                 (H = 20 + 8n)
///   H+16   u32 LE  key block length (63,592)
///   H+20           key block (white-box tables, see <see cref="WhiteBoxTables"/>)
///   audio offset   encrypted audio, to end of file
/// </code>
/// Bytes 0 to H are the standard MOGG header shared with unencrypted (v10) files; only the version
/// and offset differ. H+12 to H+15 are carried through unchanged and not interpreted.
/// </remarks>
internal readonly record struct MoggLayout(int NonceOffset, int AudioOffset)
{
    public const uint Version = 16;
    public const int NonceLength = 12;
    const int MinimumLength = 40;

    /// <summary>End of the standard header (version through Ogg map), where the v16-only fields begin.</summary>
    public int OggMapEnd => NonceOffset;
    public int KeyBlockOffset => NonceOffset + 20;

    public ReadOnlySpan<byte> Nonce(ReadOnlySpan<byte> mogg) => mogg.Slice(NonceOffset, NonceLength);
    public ReadOnlySpan<byte> KeyBlock(ReadOnlySpan<byte> mogg) => mogg.Slice(KeyBlockOffset, WhiteBoxTables.KeyBlockLength);
    public ReadOnlySpan<byte> Audio(ReadOnlySpan<byte> mogg) => mogg.Slice(AudioOffset);

    public static bool HasVersionTag(ReadOnlySpan<byte> data) =>
        data.Length >= 4 && BinaryPrimitives.ReadUInt32LittleEndian(data) == Version;

    public static MoggLayout Parse(ReadOnlySpan<byte> mogg)
    {
        if (mogg.Length < MinimumLength || !HasVersionTag(mogg))
            throw new InvalidDataException("not a version 16 mogg");

        int audioOffset = ReadInt32(mogg, 4);
        int mapCount = ReadInt32(mogg, 16);
        if (mapCount > (mogg.Length - MinimumLength) / 8)
            throw new InvalidDataException("invalid mogg map count");

        int nonceOffset = 20 + 8 * mapCount;
        int keyBlockLength = ReadInt32(mogg, nonceOffset + 16);
        if (keyBlockLength != WhiteBoxTables.KeyBlockLength)
            throw new InvalidDataException($"unexpected key block size {keyBlockLength}");

        var layout = new MoggLayout(nonceOffset, audioOffset);
        RequireRange(mogg.Length, layout.KeyBlockOffset, keyBlockLength);
        if (audioOffset < layout.KeyBlockOffset + keyBlockLength || audioOffset > mogg.Length)
            throw new InvalidDataException("invalid audio offset");
        return layout;
    }

    static int ReadInt32(ReadOnlySpan<byte> data, int offset)
    {
        RequireRange(data.Length, offset, 4);
        uint value = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(offset));
        if (value > int.MaxValue) throw new InvalidDataException("invalid mogg header value");
        return (int)value;
    }

    static void RequireRange(int length, int offset, int count)
    {
        if (offset < 0 || count < 0 || offset > length - count)
            throw new InvalidDataException("truncated or invalid mogg header");
    }
}
