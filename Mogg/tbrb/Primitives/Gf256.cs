namespace TbrbCrypto.Primitives;

/// <summary>Arithmetic in AES's GF(2^8), reduction polynomial x^8 + x^4 + x^3 + x + 1 (0x11B).</summary>
internal static class Gf256
{
    public static byte Multiply(int left, int right)
    {
        int result = 0;
        while (right != 0)
        {
            if ((right & 1) != 0) result ^= left;
            left = (left << 1) ^ ((left & 0x80) != 0 ? 0x11B : 0);
            right >>= 1;
        }
        return (byte)result;
    }

    public static byte Power(byte value, int exponent)
    {
        byte result = 1;
        while (exponent != 0)
        {
            if ((exponent & 1) != 0) result = Multiply(result, value);
            value = Multiply(value, value);
            exponent >>= 1;
        }
        return result;
    }

    /// <summary>Multiplicative inverse, mapping 0 to 0 as the AES S-box does.</summary>
    public static byte Inverse(byte value) => Power(value, 254);
}
