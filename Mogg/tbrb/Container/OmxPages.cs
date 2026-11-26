using System.Buffers.Binary;
using System;
using System.IO;

namespace TbrbCrypto.Container;

/// <summary>
/// Turns the compact stream's OMX0 pages back into standard Ogg pages, in place.
/// </summary>
/// <remarks>
/// <para>
/// The compact stream is an ordinary Ogg page sequence, page for page and byte for byte, except
/// for each page's 27-byte header:
/// </para>
/// <code>
///   bytes   Ogg field                           in the compact stream
///   0-3     capture pattern "OggS"              replaced by "OMX0"
///   4-23    version, header type, granule,      XORed as five big-endian 32-bit words with
///           serial, sequence, CRC low half      offset * 0x19660D + 0xF7846BAE (mod 2^32), where
///                                               offset is the word's position in the stream
///   24-25   CRC high half                       scrambled some other way; recomputed instead
///   26+     segment count and lacing table      unchanged
/// </code>
/// <para>
/// 0x19660D is the same LCG multiplier as the body mask (<see cref="ChunkObfuscation.UnmaskBodyByte"/>),
/// with a different constant. Page lengths never change, so every byte offset, including those in
/// the Ogg map, means the same thing in both forms.
/// </para>
/// <para>
/// Only song files use OMX0 pages. The game's other v16 streams (menu music, credits, drum trainer)
/// decrypt straight to standard Ogg pages, which are passed through unchanged.
/// </para>
/// <para>
/// Every page's CRC is checked: a restored page's recomputed CRC must agree with its unmasked low
/// half, and a plain Ogg page's must match in full. So a wrong mask or misaligned stream fails
/// loudly instead of producing bad audio.
/// </para>
/// </remarks>
internal static class OmxPages
{
    const int HeaderLength = 27;
    const int SegmentCountOffset = 26;
    const int CrcOffset = 22;

    /// <summary>Restores every page in <paramref name="stream"/>; returns the number of pages.</summary>
    public static int Restore(Span<byte> stream)
    {
        int offset = 0;
        int pageCount = 0;
        while (offset < stream.Length)
        {
            Span<byte> page = stream.Slice(offset);
            bool isOmx = page.StartsWith("OMX0"u8);
            if (page.Length < HeaderLength || !(isOmx || page.StartsWith("OggS"u8)))
                throw new InvalidDataException($"expected an OMX0 or Ogg page at stream offset {offset}");

            int segmentCount = page[SegmentCountOffset];
            if (page.Length < HeaderLength + segmentCount)
                throw new InvalidDataException($"truncated page header at stream offset {offset}");
            int bodyLength = 0;
            foreach (byte lacing in page.Slice(HeaderLength, segmentCount)) bodyLength += lacing;
            int pageLength = HeaderLength + segmentCount + bodyLength;
            if (page.Length < pageLength)
                throw new InvalidDataException($"truncated page at stream offset {offset}");
            page = page.Slice(0, pageLength);

            if (isOmx)
            {
                "OggS"u8.CopyTo(page);
                for (int field = 4; field < 24; field += 4)
                {
                    uint mask = unchecked((uint)(offset + field) * 0x19660Du + 0xF7846BAEu);
                    Span<byte> word = page.Slice(field, 4);
                    BinaryPrimitives.WriteUInt32BigEndian(word, BinaryPrimitives.ReadUInt32BigEndian(word) ^ mask);
                }
            }

            // The Ogg CRC covers the whole page with its own field zeroed. Restored pages only have a
            // trustworthy low half to compare against; plain Ogg pages must match in full.
            uint recorded = BinaryPrimitives.ReadUInt32LittleEndian(page.Slice(CrcOffset));
            page.Slice(CrcOffset, 4).Clear();
            uint crc = OggCrc.Compute(page);
            bool valid = isOmx ? (ushort)crc == (ushort)recorded : crc == recorded;
            if (!valid) throw new InvalidDataException($"page at stream offset {offset} failed its CRC check");
            BinaryPrimitives.WriteUInt32LittleEndian(page.Slice(CrcOffset), crc);

            offset += pageLength;
            pageCount++;
        }
        return pageCount;
    }
}

/// <summary>The Ogg page checksum: CRC-32, polynomial 0x04C11DB7, not reflected, zero initial value.</summary>
internal static class OggCrc
{
    static readonly uint[] Table = BuildTable();

    public static uint Compute(ReadOnlySpan<byte> data)
    {
        uint crc = 0;
        foreach (byte value in data) crc = (crc << 8) ^ Table[(crc >> 24) ^ value];
        return crc;
    }

    static uint[] BuildTable()
    {
        var table = new uint[256];
        for (uint i = 0; i < 256; i++)
        {
            uint r = i << 24;
            for (int bit = 0; bit < 8; bit++) r = (r & 0x80000000) != 0 ? (r << 1) ^ 0x04C11DB7 : r << 1;
            table[i] = r;
        }
        return table;
    }
}
