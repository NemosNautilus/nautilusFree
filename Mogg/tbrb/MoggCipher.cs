using System.Buffers.Binary;
using TbrbCrypto.Container;
using TbrbCrypto.Primitives;
using TbrbCrypto.WhiteBox;
using System.IO;
using System;

namespace TbrbCrypto;

/// <summary>
/// Key recovery, decryption, conversion to unencrypted v10, and re-keying for
/// Rock Band: The Beatles version-16 MOGG files.
/// </summary>
/// <remarks>
/// Every operation recovers the song's key from the white-box tables inside the file, so no
/// external key material is needed. Recovery takes roughly 0.1-0.6 s per file; decryption itself
/// adds little. Inputs are never modified.
/// <para>
/// Malformed input (wrong version, bad header, checksum mismatch, or tables that don't have the
/// expected structure) throws <see cref="InvalidDataException"/>.
/// </para>
/// </remarks>
public static class MoggCipher
{
    public const int KeyLength = Aes128.KeyLength;
    const uint UnencryptedVersion = 10;

    /// <summary>Recovers the song's AES-128 key.</summary>
    /// <param name="data">A v16 MOGG, a raw 63,592-byte key block, or a 63,664-byte table-memory dump.</param>
    /// <exception cref="ArgumentNullException"><paramref name="data"/> is null.</exception>
    /// <exception cref="InvalidDataException">The data is not in one of those formats, or no key could be recovered.</exception>
    public static byte[] RecoverKey(byte[] data)
    {
        if (data == null)
            throw new ArgumentNullException(nameof(data));
        return KeyRecovery.Recover(LoadTables(data)).Key;
    }

    /// <summary>
    /// Decrypts the audio section to the compact stream: Ogg data whose page headers are still in
    /// the game's OMX0 form. Use <see cref="ToUnencryptedV10"/> for audio other tools can read.
    /// </summary>
    /// <exception cref="ArgumentNullException"><paramref name="mogg"/> is null.</exception>
    /// <exception cref="InvalidDataException"><paramref name="mogg"/> is not a valid v16 MOGG.</exception>
    public static byte[] Decrypt(byte[] mogg)
    {
        if (mogg == null)
            throw new ArgumentNullException(nameof(mogg));
        MoggLayout layout = MoggLayout.Parse(mogg);
        var cipher = RecoveredWhiteBox.Recover(WhiteBoxTables.FromKeyBlock(layout.KeyBlock(mogg)));
        ReadOnlySpan<byte> audio = layout.Audio(mogg);
        var compact = new byte[audio.Length];

        for (int chunk = 0; chunk < ChunkObfuscation.ChunkCount(audio.Length); chunk++)
        {
            byte[] keystream = cipher.HeadKeystream(ChunkObfuscation.ChunkInput(layout.Nonce(mogg), chunk));
            int start = chunk * ChunkObfuscation.ChunkSize;
            int end = Math.Min(start + ChunkObfuscation.ChunkSize, audio.Length);
            for (int i = start; i < end; i++)
            {
                int inChunk = i - start;
                compact[i] = inChunk < ChunkObfuscation.HeadLength
                    ? ChunkObfuscation.DecryptHeadByte(audio[i], keystream[inChunk])
                    : ChunkObfuscation.UnmaskBodyByte(audio[i], i);
            }
        }
        return compact;
    }

    /// <summary>
    /// Converts to an unencrypted version-10 MOGG: the original header and Ogg map followed by a
    /// standard Ogg Vorbis stream, the layout other Rock Band tools read.
    /// </summary>
    /// <remarks>
    /// The header is copied verbatim except for the version (now 10) and the Ogg offset (now
    /// straight after the map). The nonce and key block are dropped. The Ogg map is not rebuilt:
    /// restoring the OMX0 pages leaves every byte where it was, so its offsets still point at the
    /// same audio.
    /// </remarks>
    /// <exception cref="ArgumentNullException"><paramref name="mogg"/> is null.</exception>
    /// <exception cref="InvalidDataException">
    /// <paramref name="mogg"/> is not a valid v16 MOGG, or its audio is not a well-formed OMX0 page stream.
    /// </exception>
    public static byte[] ToUnencryptedV10(byte[] mogg)
    {
        byte[] ogg = Decrypt(mogg);
        OmxPages.Restore(ogg);

        int headerLength = MoggLayout.Parse(mogg).OggMapEnd;
        var v10 = new byte[headerLength + ogg.Length];
        mogg.AsSpan(0, headerLength).CopyTo(v10);
        BinaryPrimitives.WriteUInt32LittleEndian(v10.AsSpan(0), UnencryptedVersion);
        BinaryPrimitives.WriteUInt32LittleEndian(v10.AsSpan(4), (uint)headerLength);
        ogg.CopyTo(v10, headerLength);
        return v10;
    }

    /// <summary>Returns a complete encrypted copy of <paramref name="mogg"/> that uses <paramref name="newKey"/>.</summary>
    /// <remarks>
    /// The original byte encodings, header, nonce, Ogg map and padding are kept. Only the key-bearing
    /// tables, their checksums and the 128-byte chunk heads change, so the Vorbis audio is never decoded
    /// or re-encoded. Re-keying with the original key reproduces the input exactly.
    /// </remarks>
    /// <exception cref="ArgumentNullException"><paramref name="mogg"/> or <paramref name="newKey"/> is null.</exception>
    /// <exception cref="ArgumentException"><paramref name="newKey"/> is not 16 bytes.</exception>
    /// <exception cref="InvalidDataException"><paramref name="mogg"/> is not a valid v16 MOGG.</exception>
    /// <exception cref="InvalidOperationException">
    /// Internal self-check failed: the regenerated tables did not recover <paramref name="newKey"/>. Not expected in practice.
    /// </exception>
    public static byte[] Rekey(byte[] mogg, byte[] newKey)
    {
        Aes128.RequireKey(newKey, nameof(newKey));
        if (mogg == null)
            throw new ArgumentNullException(nameof(mogg));
        MoggLayout layout = MoggLayout.Parse(mogg);
        ReadOnlySpan<byte> keyBlock = layout.KeyBlock(mogg);

        var oldCipher = RecoveredWhiteBox.Recover(WhiteBoxTables.FromKeyBlock(keyBlock));
        WhiteBoxTables newTables = oldCipher.Rekey(newKey);
        var newCipher = RecoveredWhiteBox.Recover(newTables);
        if (!newCipher.Key.AsSpan().SequenceEqual(newKey))
            throw new InvalidOperationException("rekeyed tables do not recover the requested AES key");

        byte[] result = (byte[])mogg.Clone();
        newTables.ToKeyBlock(keyBlock).CopyTo(result, layout.KeyBlockOffset);

        int audioLength = mogg.Length - layout.AudioOffset;
        for (int chunk = 0; chunk < ChunkObfuscation.ChunkCount(audioLength); chunk++)
        {
            byte[] input = ChunkObfuscation.ChunkInput(layout.Nonce(mogg), chunk);
            byte[] oldKeystream = oldCipher.HeadKeystream(input);
            byte[] newKeystream = newCipher.HeadKeystream(input);
            int start = layout.AudioOffset + chunk * ChunkObfuscation.ChunkSize;
            int headLength = Math.Min(ChunkObfuscation.HeadLength, mogg.Length - start);
            for (int i = 0; i < headLength; i++)
            {
                byte plain = ChunkObfuscation.DecryptHeadByte(mogg[start + i], oldKeystream[i]);
                result[start + i] = ChunkObfuscation.EncryptHeadByte(plain, newKeystream[i]);
            }
        }
        return result;
    }

    static WhiteBoxTables LoadTables(byte[] data)
    {
        // The version tag wins: a tiny mogg can be exactly as long as a raw dump.
        bool isRawDump = data.Length is WhiteBoxTables.MemoryLength or WhiteBoxTables.KeyBlockLength;
        if (MoggLayout.HasVersionTag(data) || !isRawDump)
            return WhiteBoxTables.FromKeyBlock(MoggLayout.Parse(data).KeyBlock(data));
        return data.Length == WhiteBoxTables.MemoryLength
            ? new WhiteBoxTables(data)
            : WhiteBoxTables.FromKeyBlock(data);
    }
}
