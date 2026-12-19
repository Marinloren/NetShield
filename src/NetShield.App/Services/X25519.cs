using System.Numerics;
using System.Security.Cryptography;

namespace NetShield.Services;

/// <summary>
/// Curve25519 (X25519) scalar multiplication.
/// The .NET BCL ships no X25519 API, so the public key is derived from the
/// private key with a Montgomery ladder over GF(2^255-19), as described in RFC 7748.
/// </summary>
public static class X25519
{
    private const int KeySize = 32;
    private const int A24 = 121665;
    private const int BasePoint = 9;

    private static readonly BigInteger P = BigInteger.Pow(2, 255) - 19;

    /// <summary>Random clamped private key, ready for use as a WireGuard PrivateKey.</summary>
    public static byte[] GeneratePrivateKey()
    {
        byte[] key = RandomNumberGenerator.GetBytes(KeySize);
        ClampPrivateKey(key);
        return key;
    }

    /// <summary>RFC 7748 clamping: clears the low 3 bits and the high bit of the last byte.</summary>
    public static void ClampPrivateKey(byte[] key)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (key.Length != KeySize)
            throw new ArgumentException($"Ключ X25519 должен содержать {KeySize} байт.", nameof(key));

        key[0] &= 248;
        key[KeySize - 1] &= 127;
        key[KeySize - 1] |= 64;
    }

    public static byte[] GetPublicKey(byte[] privateKey) => ScalarMult(privateKey, ToLittleEndianBigInteger(BasePoint));

    /// <summary>Derives the public key from a base64 WireGuard private key.</summary>
    public static bool TryGetPublicKey(string privateKeyBase64, out string publicKeyBase64)
    {
        publicKeyBase64 = string.Empty;
        if (string.IsNullOrWhiteSpace(privateKeyBase64)) return false;

        try
        {
            byte[] raw = Convert.FromBase64String(privateKeyBase64.Trim());
            if (raw.Length != KeySize) return false;

            publicKeyBase64 = Convert.ToBase64String(GetPublicKey(raw));
            return true;
        }
        catch (FormatException)
        {
            return false;
        }
    }

    public static byte[] ScalarMult(byte[] privateKey, byte[] uCoordinate)
    {
        ArgumentNullException.ThrowIfNull(privateKey);
        ArgumentNullException.ThrowIfNull(uCoordinate);
        if (privateKey.Length != KeySize)
            throw new ArgumentException($"Приватный ключ должен содержать {KeySize} байт.", nameof(privateKey));
        if (uCoordinate.Length != KeySize)
            throw new ArgumentException($"Координата должна содержать {KeySize} байт.", nameof(uCoordinate));

        byte[] scalar = (byte[])privateKey.Clone();
        ClampPrivateKey(scalar);

        // RFC 7748: X25519 masks the most significant bit of the last u-coordinate byte.
        byte[] uBytes = (byte[])uCoordinate.Clone();
        uBytes[KeySize - 1] &= 0x7f;

        BigInteger k = FromLittleEndian(scalar);
        BigInteger u = FromLittleEndian(uBytes) % P;

        BigInteger x1 = u;
        BigInteger x2 = BigInteger.One, z2 = BigInteger.Zero;
        BigInteger x3 = u, z3 = BigInteger.One;
        int swap = 0;

        for (int bit = 255; bit >= 0; bit--)
        {
            int kBit = (scalar[bit >> 3] >> (bit & 7)) & 1;

            swap ^= kBit;
            if (swap == 1)
            {
                (x2, x3) = (x3, x2);
                (z2, z3) = (z3, z2);
            }
            swap = kBit;

            BigInteger a = Mod(x2 + z2);
            BigInteger aa = Mod(a * a);
            BigInteger b = Mod(x2 - z2);
            BigInteger bb = Mod(b * b);
            BigInteger e = Mod(aa - bb);
            BigInteger c = Mod(x3 + z3);
            BigInteger d = Mod(x3 - z3);
            BigInteger da = Mod(d * a);
            BigInteger cb = Mod(c * b);
            BigInteger sum = Mod(da + cb);
            BigInteger diff = Mod(da - cb);

            x3 = Mod(sum * sum);
            z3 = Mod(x1 * Mod(diff * diff));
            x2 = Mod(aa * bb);
            z2 = Mod(e * Mod(aa + A24 * e));
        }

        if (swap == 1)
        {
            (x2, x3) = (x3, x2);
            (z2, z3) = (z3, z2);
        }

        // z2 == 0 means a small-order point; return all zeros instead of dividing by zero.
        if (z2.IsZero) return new byte[KeySize];

        BigInteger result = Mod(x2 * BigInteger.ModPow(z2, P - 2, P));
        return ToLittleEndian(result);
    }

    private static BigInteger Mod(BigInteger value)
    {
        BigInteger r = value % P;
        return r.Sign < 0 ? r + P : r;
    }

    private static BigInteger FromLittleEndian(byte[] littleEndian)
    {
        // An extra leading zero byte keeps the value positive (two's complement).
        byte[] padded = new byte[littleEndian.Length + 1];
        Buffer.BlockCopy(littleEndian, 0, padded, 0, littleEndian.Length);
        return new BigInteger(padded, isBigEndian: false);
    }

    private static byte[] ToLittleEndian(BigInteger value)
    {
        byte[] raw = value.ToByteArray();
        byte[] result = new byte[KeySize];
        Array.Copy(raw, 0, result, 0, Math.Min(raw.Length, KeySize));
        return result;
    }

    private static byte[] ToLittleEndianBigInteger(int value)
    {
        byte[] result = new byte[KeySize];
        result[0] = (byte)value;
        return result;
    }
}