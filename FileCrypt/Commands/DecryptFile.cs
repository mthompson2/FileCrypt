using CommandLine;
using CryptoDemo.Objects;
using CryptoFileDemo.Crypto;
using Spectre.Console;
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;

namespace FileCrypt.Commands
{
    [Verb("decrypt", HelpText = "Encrypts a file using all of the public keys in the provided keystore")]
    public class DecryptFile : Command
    {
        [Option('f', "filepath", Required = true, HelpText = "File to encrypt.")]
        public string FilePath { get; set; } = "";


        [Option('k', "keystore", Required = true, HelpText = "Keystore to use for the encryption")]
        public string KeyStoreFilePath { get; set; } = "";


        public override void Execute()
        {
            KeyStore ks = KeyStore.Load(KeyStoreFilePath);

            byte[] encryptedPayload = File.ReadAllBytes(FilePath);

            // First we need to extract the envelope and the ciphertext from the file.  We will read the length of the envelope from the start of the file, then read the envelope, then read the ciphertext.
            (EncryptionEnvelope envelope, byte[] cipherText) = EncryptionEnvelope.ParsePayload(encryptedPayload);

            string currentUser = ks.Name;

            // Check the signature is valid
            KeyPair signingKey = ks.KeyPairs.Where(x => (x.KeyPurpose == KeyPair.KeyPurposes.MLDsa) && (x.Name==envelope.SigningUser)).FirstOrDefault()!;

            bool isSignatureValid = MLDSASigning.Verify(cipherText, envelope.Signature, signingKey.PublicKey!);

            if (isSignatureValid)
            {
                Console.WriteLine($"Signature is valid.  File was signed by {envelope.SigningUser}");
            }
            else
            {
                Console.WriteLine($"Signature is NOT valid.  File may have been tampered with or corrupted.");
                return;
            }

            // Find the current users version of the encrypted AES key in the envelope
            EncryptionRecipientData  encryptionDataForUser= envelope.EncryptedKeys.Where(x => x.RecipientUser == currentUser).FirstOrDefault()!;

            byte[] sharedKeyForUser = MLKEMEncryption.Decapsulate(encryptionDataForUser.EncapsulatedKey, ks.GetMyPrivateKeyFor(KeyPair.KeyPurposes.MLKem));
            byte[] sharedAESKey = AESEncryption.DecryptBytes(encryptionDataForUser.EncryptedAESKey, sharedKeyForUser);



            byte[] plainText = AESEncryption.DecryptBytes(cipherText, sharedAESKey);


            string decryptedFilePath = GetDecryptedFilePath(FilePath);
            System.IO.File.WriteAllBytes(decryptedFilePath, plainText);

            Console.WriteLine($"File Decrypted and saved to {decryptedFilePath}.  People who could decrypt the file are:");

            var table = new Table();

            // Add columns
            table.AddColumn("Name");

            foreach (var kp in envelope.EncryptedKeys)
            {
                table.AddRow(kp.RecipientUser);
            }


            AnsiConsole.Write(table);
        }


        public static string GetDecryptedFilePath(string inputPath)
        {
            // Get directory
            string? directory = Path.GetDirectoryName(inputPath);

            // Get filename without extension (.enc removed)
            string fileNameWithoutExtension = Path.GetFileNameWithoutExtension(inputPath);

            // Add prefix
            string newFileName = $"Decrypted_{fileNameWithoutExtension}";

            // Recombine path
            return Path.Combine(directory ?? string.Empty, newFileName);
        }
    }
}
