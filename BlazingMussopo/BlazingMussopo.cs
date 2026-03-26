using System.Diagnostics;
using System.Numerics;

namespace BlazingMussopo;

public record BlazingMussopoPublicKey(BigInteger P, BigInteger G, BigInteger Y);
public record BlazingMussopoPrivateKey(BigInteger P, BigInteger G, BigInteger X);

public record BlazingMussopoEncryptedPayload(
    byte[] EphemeralKeyC1,
    byte[] IV,
    byte[] Ciphertext,
    byte[] MAC
);

public static class BlazingMussopoPRNG
{
    private static ulong _state = (ulong)Stopwatch.GetTimestamp() ^ (ulong)Environment.TickCount64;

    public static byte[] GenerateBytes(int length)
    {
        byte[] result = new byte[length];
        for (int i = 0; i < length; i++)
        {
            _state ^= _state >> 12;
            _state ^= _state << 25;
            _state ^= _state >> 27;
            ulong val = _state * 0x2545F4914F6CDD1D;
            result[i] = (byte)((val >> 32) & 0xFF);
        }
        return result;
    }

    public static BigInteger GenerateBigInteger(int bitLength)
    {
        int byteLength = bitLength / 8;
        byte[] bytes = GenerateBytes(byteLength);
        bytes[bytes.Length - 1] &= 0x7F;
        bytes[bytes.Length - 1] |= 0x40;
        return new BigInteger(bytes);
    }
}

public static class BlazingMussopoHash
{
    public static byte[] ComputeHash(byte[] data)
    {
        uint[] state = {
            0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
            0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
        };

        int paddingLength = 64 - (data.Length % 64);
        byte[] paddedData = new byte[data.Length + paddingLength];
        Array.Copy(data, paddedData, data.Length);
        paddedData[data.Length] = 0x80;

        for (int i = 0; i < paddedData.Length; i += 64)
            ProcessBlock(paddedData, i, state);

        byte[] hash = new byte[32];
        for (int i = 0; i < 8; i++)
        {
            byte[] stateBytes = BitConverter.GetBytes(state[i]);
            if (BitConverter.IsLittleEndian) Array.Reverse(stateBytes);
            Array.Copy(stateBytes, 0, hash, i * 4, 4);
        }
        return hash;
    }

    private static void ProcessBlock(byte[] block, int offset, uint[] state)
    {
        uint a = state[0], b = state[1], c = state[2], d = state[3];
        for (int i = 0; i < 16; i++)
        {
            uint word = BitConverter.ToUInt32(block, offset + (i * 4));
            a = RotateLeft(a + b + word, 7) ^ c;
            b = RotateLeft(b + c, 11) ^ d;
            c = RotateLeft(c + d + word, 13) ^ a;
            d = RotateLeft(d + a, 17) ^ b;
        }
        state[0] ^= a; state[1] ^= b; state[2] ^= c; state[3] ^= d;
    }

    private static uint RotateLeft(uint value, int offset) => (value << offset) | (value >> (32 - offset));
}

public static class BlazingMussopoGalois
{
    public static readonly byte[] SBox = {
        0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
        0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
        0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
        0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
        0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
        0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
        0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
        0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
        0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
        0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
        0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
        0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
        0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
        0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
        0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
        0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16
    };

    public static readonly byte[] InvSBox = {
        0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
        0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
        0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
        0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
        0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
        0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
        0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
        0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
        0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
        0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
        0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
        0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
        0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
        0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
        0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
        0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d
    };
}

public class BlazingMussopoCipher
{
    private readonly byte[][] _roundKeys;
    private const int Rounds = 5;

    public BlazingMussopoCipher(byte[] key256Bit)
    {
        if (key256Bit.Length != 32) throw new ArgumentException("The key must be of 256 bits.");

        _roundKeys = new byte[Rounds + 1][];
        byte[] currentKey = new byte[32];
        Array.Copy(key256Bit, currentKey, 32);

        for (int i = 0; i <= Rounds; i++)
        {
            _roundKeys[i] = new byte[32];
            Array.Copy(currentKey, _roundKeys[i], 32);
            currentKey = BlazingMussopoHash.ComputeHash(currentKey);
        }
    }

    public byte[] EncryptCBC(byte[] plaintext, byte[] iv)
    {
        byte[] ciphertext = new byte[plaintext.Length];
        byte[] previousBlock = new byte[32];
        Array.Copy(iv, previousBlock, 32);

        for (int i = 0; i < plaintext.Length; i += 32)
        {
            byte[] block = new byte[32];
            Array.Copy(plaintext, i, block, 0, 32);

            for (int j = 0; j < 32; j++) block[j] ^= previousBlock[j];

            byte[] encryptedBlock = EncryptBlock(block);

            Array.Copy(encryptedBlock, 0, ciphertext, i, 32);
            Array.Copy(encryptedBlock, previousBlock, 32);
        }
        return ciphertext;
    }

    public byte[] DecryptCBC(byte[] ciphertext, byte[] iv)
    {
        byte[] plaintext = new byte[ciphertext.Length];
        byte[] previousBlock = new byte[32];
        Array.Copy(iv, previousBlock, 32);

        for (int i = 0; i < ciphertext.Length; i += 32)
        {
            byte[] block = new byte[32];
            Array.Copy(ciphertext, i, block, 0, 32);

            byte[] decryptedBlock = DecryptBlock(block);

            for (int j = 0; j < 32; j++) decryptedBlock[j] ^= previousBlock[j];

            Array.Copy(decryptedBlock, 0, plaintext, i, 32);
            Array.Copy(block, previousBlock, 32);
        }
        return plaintext;
    }

    private byte[] EncryptBlock(byte[] block)
    {
        byte[] state = new byte[32];
        Array.Copy(block, state, 32);

        for (int r = 0; r < Rounds; r++)
        {
            for (int i = 0; i < 32; i++) state[i] ^= _roundKeys[r][i];
            for (int i = 0; i < 32; i++) state[i] = BlazingMussopoGalois.SBox[state[i]];

            byte[] temp = new byte[32];
            for (int i = 0; i < 32; i++) temp[(i * 5) % 32] = state[i];
            state = temp;
        }

        for (int i = 0; i < 32; i++) state[i] ^= _roundKeys[Rounds][i];
        return state;
    }

    private byte[] DecryptBlock(byte[] block)
    {
        byte[] state = new byte[32];
        Array.Copy(block, state, 32);
        for (int i = 0; i < 32; i++) state[i] ^= _roundKeys[Rounds][i];

        for (int r = Rounds - 1; r >= 0; r--)
        {
            byte[] temp = new byte[32];
            for (int i = 0; i < 32; i++) temp[(i * 13) % 32] = state[i];
            state = temp;
            for (int i = 0; i < 32; i++) state[i] = BlazingMussopoGalois.InvSBox[state[i]];
            for (int i = 0; i < 32; i++) state[i] ^= _roundKeys[r][i];
        }

        return state;
    }
}

public static class BlazingMussopoPadding
{
    private const int BlockSize = 32;

    public static byte[] ApplyPadding(byte[] input)
    {
        int paddingAmount = BlockSize - (input.Length % BlockSize);
        byte[] padded = new byte[input.Length + paddingAmount];
        Array.Copy(input, padded, input.Length);
        for (int i = input.Length; i < padded.Length; i++)
        {
            padded[i] = (byte)paddingAmount;
        }
        return padded;
    }

    public static byte[] RemovePadding(byte[] input)
    {
        int paddingAmount = input[input.Length - 1];
        if (paddingAmount <= 0 || paddingAmount > BlockSize)
            throw new Exception($"Padding invalid or corrupted. Detected value: {paddingAmount}");

        byte[] unpadded = new byte[input.Length - paddingAmount];
        Array.Copy(input, unpadded, input.Length - paddingAmount);
        return unpadded;
    }
}

public class BlazingMussopoCryptSystem
{
    public static (BlazingMussopoPublicKey PublicKey, BlazingMussopoPrivateKey PrivateKey) GenerateKeys()
    {
        BigInteger p = BlazingMussopoPRNG.GenerateBigInteger(2048);
        p |= BigInteger.One;
        BigInteger g = new BigInteger(2);
        BigInteger x = BlazingMussopoPRNG.GenerateBigInteger(2048) % (p - 1);
        if (x < 0) x = -x;
        BigInteger y = BigInteger.ModPow(g, x, p);

        return (new BlazingMussopoPublicKey(p, g, y), new BlazingMussopoPrivateKey(p, g, x));
    }

    public static BlazingMussopoEncryptedPayload Encrypt(byte[] data, BlazingMussopoPublicKey pubKey)
    {
        BigInteger k = BlazingMussopoPRNG.GenerateBigInteger(512);
        BigInteger c1 = BigInteger.ModPow(pubKey.G, k, pubKey.P);
        BigInteger s = BigInteger.ModPow(pubKey.Y, k, pubKey.P);

        byte[] symKey = BlazingMussopoHash.ComputeHash(s.ToByteArray());
        byte[] paddedData = BlazingMussopoPadding.ApplyPadding(data);
        byte[] iv = BlazingMussopoPRNG.GenerateBytes(32);

        BlazingMussopoCipher cipher = new BlazingMussopoCipher(symKey);
        byte[] ciphertext = cipher.EncryptCBC(paddedData, iv);

        byte[] macData = new byte[iv.Length + ciphertext.Length + symKey.Length];
        Array.Copy(iv, 0, macData, 0, iv.Length);
        Array.Copy(ciphertext, 0, macData, iv.Length, ciphertext.Length);
        Array.Copy(symKey, 0, macData, iv.Length + ciphertext.Length, symKey.Length);
        byte[] mac = BlazingMussopoHash.ComputeHash(macData);

        return new BlazingMussopoEncryptedPayload(c1.ToByteArray(), iv, ciphertext, mac);
    }

    public static byte[] Decrypt(BlazingMussopoEncryptedPayload payload, BlazingMussopoPrivateKey privKey)
    {
        BigInteger c1 = new BigInteger(payload.EphemeralKeyC1);
        BigInteger s = BigInteger.ModPow(c1, privKey.X, privKey.P);
        byte[] symKey = BlazingMussopoHash.ComputeHash(s.ToByteArray());

        byte[] macData = new byte[payload.IV.Length + payload.Ciphertext.Length + symKey.Length];
        Array.Copy(payload.IV, 0, macData, 0, payload.IV.Length);
        Array.Copy(payload.Ciphertext, 0, macData, payload.IV.Length, payload.Ciphertext.Length);
        Array.Copy(symKey, 0, macData, payload.IV.Length + payload.Ciphertext.Length, symKey.Length);

        byte[] calculatedMac = BlazingMussopoHash.ComputeHash(macData);
        for (int i = 0; i < calculatedMac.Length; i++)
        {
            if (calculatedMac[i] != payload.MAC[i]) throw new UnauthorizedAccessException("Integrity check failed");
        }

        BlazingMussopoCipher cipher = new BlazingMussopoCipher(symKey);
        byte[] paddedData = cipher.DecryptCBC(payload.Ciphertext, payload.IV);

        return BlazingMussopoPadding.RemovePadding(paddedData);
    }
}