using System;

namespace TbrbCrypto.Container;

/// <summary>
/// The byte-level scheme wrapped around the white-box AES keystream.
/// </summary>
/// <remarks>
/// <para>
/// Audio is processed in 4,096-byte chunks. The first 128 bytes of each chunk (its "head") are
/// encrypted with eight AES keystream blocks derived from the file nonce and the chunk index.
/// The remaining bytes are XORed with a fixed, key-independent LCG mask.
/// </para>
/// <code>
///   chunk 0                        chunk 1
///   [head: 128][body: 3,968      ] [head: 128][body: 3,968      ] ...
///    AES keystream  LCG mask         AES keystream  LCG mask
/// </code>
/// <para>
/// So only 1/32 of the audio actually depends on the AES key. That is why re-keying only has to
/// rewrite chunk heads; body bytes are identical under any key.
/// </para>
/// <para>
/// Every transform here is an affine map on bytes, mod 256 (multiply by an odd constant, then add),
/// or an XOR. An odd multiplier is always invertible mod 256, so each step can be undone exactly.
/// </para>
/// </remarks>
internal static class ChunkObfuscation
{
    public const int ChunkSize = 4096;
    public const int HeadLength = 128;
    public const int BlocksPerHead = HeadLength / 16;

    // Ceiling division; the last chunk may be partial (or even shorter than a head).
    // Computed in long so a near-int.MaxValue length cannot overflow.
    public static int ChunkCount(int audioLength) => (int)(((long)audioLength + ChunkSize - 1) / ChunkSize);

    /// <summary>The encoded 16-byte white-box input for a chunk: 12 nonce bytes then a big-endian block counter.</summary>
    /// <remarks>
    /// <para>
    /// This is the value the game feeds to its white-box input tables, not the raw AES input. The
    /// white-box's round-0 encodings turn it into the actual AES plaintext block.
    /// </para>
    /// <para>
    /// The counter is the index of the chunk's first keystream block: each chunk uses eight blocks,
    /// so chunk n starts at block 8n. Within a head, the white-box's counter table advances the
    /// counter itself. In the encoded domain that table adds 1 to byte 15 (verified on all 58 game
    /// files). Since 8n has its low three bits clear, counting through the eight blocks never carries
    /// out of byte 15. That is why only byte 15 changes between blocks.
    /// </para>
    /// </remarks>
    public static byte[] ChunkInput(ReadOnlySpan<byte> nonce, int chunk)
    {
        var encoded = new byte[16];
        // Bytes 0-11: the 12-byte nonce stored in the file header.
        for (int i = 0; i < 12; i++) encoded[i] = EncodeInputByte(nonce[i]);
        // Bytes 12-15: the block counter, most significant byte first.
        uint counter = unchecked((uint)chunk * BlocksPerHead);
        for (int j = 0; j < 4; j++) encoded[12 + j] = EncodeInputByte((byte)(counter >> (24 - 8 * j)));
        return encoded;
    }

    /// <summary>Decrypts one head byte with the matching keystream byte.</summary>
    /// <remarks>
    /// The ciphertext goes through two layers: an affine scramble <c>c -> 99c + 38 (mod 256)</c>, then
    /// an XOR with a mask derived from the keystream byte. The scramble alone is key-independent
    /// obfuscation; the XOR is what makes the result depend on AES.
    /// </remarks>
    public static byte DecryptHeadByte(byte encrypted, byte keystream)
    {
        int unscrambled = (99 * encrypted + 38) & 0xFF;
        return (byte)(unscrambled ^ HeadMask(keystream));
    }

    /// <summary>Exact inverse of <see cref="DecryptHeadByte"/>; used only when re-keying.</summary>
    /// <remarks>
    /// Undo the XOR, subtract 38, then multiply by 99's inverse mod 256. That inverse is 75, because
    /// 99 * 75 = 7425 = 29 * 256 + 1. The <c>(byte)</c> cast reduces mod 256 and also handles the
    /// negative intermediate when <c>unscrambled &lt; 38</c>.
    /// </remarks>
    public static byte EncryptHeadByte(byte plain, byte keystream)
    {
        int unscrambled = plain ^ HeadMask(keystream);
        return (byte)(75 * (unscrambled - 38));
    }

    /// <summary>Removes the fixed mask from a body byte (any byte outside a chunk head).</summary>
    /// <param name="audioPosition">Offset of the byte from the start of the audio section.</param>
    /// <remarks>
    /// <para>
    /// Each aligned 4-byte group shares one 32-bit mask word, computed directly from the group's
    /// offset: <c>offset * 1664525 + 0x84F55A7E</c> (mod 2^32). 1664525 (0x19660D) is the
    /// well-known Numerical Recipes LCG multiplier. The word's bytes apply most significant first,
    /// so byte k of a group uses bits 31-24, 23-16, 15-8, 7-0 for k = 0..3.
    /// </para>
    /// <para>
    /// The position counts from the start of the audio, not the chunk, and it advances through head
    /// bytes too even though heads are not masked this way. XOR is its own inverse, so the same
    /// function would also apply the mask.
    /// </para>
    /// </remarks>
    public static byte UnmaskBodyByte(byte value, int audioPosition)
    {
        uint mask = unchecked((uint)(audioPosition & ~3) * 0x19660Du + 0x84F55A7Eu);
        return (byte)(value ^ (byte)(mask >> (24 - 8 * (audioPosition & 3))));
    }

    // Affine byte map x -> 0xBF * x + 0x8D (mod 256), applied to every byte of the white-box input.
    // 0xBF is odd, so this is a bijection. Adding 1 before encoding adds 0xBF after it.
    static byte EncodeInputByte(int value) => (byte)(value * 0xBF + 0x8D);

    // Turns a keystream byte into the XOR mask for a head byte. Taking the byte as two nibbles
    // (high h, low l):
    //   255 - k                  is ~k (bitwise NOT), since there is no borrow from 0xFF
    //   + 16 * ((3l + 2) & 15)   adds a multiple of 16, changing only the high nibble
    //   ^ 38                     a final constant (0x26)
    // giving low nibble ~l and high nibble (~h + 3l + 2) mod 16, before the XOR with 0x26.
    // The low nibble fixes l, which then fixes h, so the map is also a bijection.
    static byte HeadMask(byte keystream)
    {
        int lowNibble = keystream & 15;
        int decoded = (255 - keystream) + 16 * ((3 * lowNibble + 2) & 15);
        return (byte)(decoded ^ 38);
    }
}
