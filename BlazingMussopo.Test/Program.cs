using System.Text;
using BlazingMussopo;

public class Program
{
    public static void Main()
    {
        Console.WriteLine("Generating 2048 bits crypto keys...");
        var (publicKey, privateKey) = BlazingMussopoCryptSystem.GenerateKeys();

        string secretMessage = "This is a top secret payload.";
        byte[] payloadBytes = Encoding.UTF8.GetBytes(secretMessage);

        var encrypted = BlazingMussopoCryptSystem.Encrypt(payloadBytes, publicKey);
        Console.WriteLine($"Encryption completed. Ciphertext len: {encrypted.Ciphertext.Length} bytes");

        byte[] decryptedBytes = BlazingMussopoCryptSystem.Decrypt(encrypted, privateKey);
        string decryptedMessage = Encoding.UTF8.GetString(decryptedBytes);
        Console.WriteLine($"Decrypted message: {decryptedMessage}");
        Console.ReadLine();
    }
}